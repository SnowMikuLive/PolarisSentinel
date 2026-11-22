using System.Diagnostics;
using System.Text.Json;
using PolarisSentinel.Core.Models;

namespace PolarisSentinel.TrafficCapture;

internal sealed class RustCaptureWorker : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private static readonly Lazy<bool> ProtocolInitialized = new(() =>
    {
        // Initialize nested JSON contracts and flow translation before the first capture starts.
        // This sample is used only by the decoder and never enters the detection pipeline.
        const string sample = """
            {"type":"events","events":[{"triggerQpc":0,"producedQpc":0,"event":{
            "kind":"immediate","trigger":0,"sourceIp":"192.0.2.1","sourcePort":1,
            "destinationIp":"192.0.2.2","destinationPort":2,"protocol":6,"start":0,"end":0,
            "inbound":true,"flags":[0,0,0,0,0],"features":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
            "verdict":{"known":true,"spoofed":false,"attackType":"DoS","description":"Decoder warmup",
            "aggregate":{"totalPackets":0,"distinctPorts":0,"distinctDestinationIps":0,"synCount":0,
            "ackCount":0,"icmpCount":0,"authConnections":0,"windowSeconds":10}}}}]}
            """;
        var message = JsonSerializer.Deserialize<WorkerMessage>(sample, JsonOptions)!;
        _ = message.Events![0].Event.ToFlow(localTime: true);
        return true;
    });
    private readonly Process _process;
    private readonly Task<string> _stderr;
    private readonly StreamReader _stdout;
    private bool _disposed;

    public int Id => _process.Id;

    private RustCaptureWorker(Process process)
    {
        _process = process;
        _stderr = process.StandardError.ReadToEndAsync();
        _stdout = process.StandardOutput;
    }

    public static RustCaptureWorker Start(string path, IEnumerable<string> arguments)
    {
        _ = ProtocolInitialized.Value;
        var start = new ProcessStartInfo(path)
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string argument in arguments)
            start.ArgumentList.Add(argument);
        var process = Process.Start(start) ?? throw new IOException("Could not launch Rust capture.");
        var worker = new RustCaptureWorker(process);
        try
        {
            var ready = worker.ReadMessageAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
            if (ready.Type != "ready" || ready.Version != 1)
                throw new InvalidDataException("Unexpected Rust capture protocol version.");
            return worker;
        }
        catch
        {
            worker.Dispose();
            throw;
        }
    }

    public void SetHeuristics(bool enabled)
    {
        _process.StandardInput.WriteLine(enabled ? "heuristics true" : "heuristics false");
        _process.StandardInput.Flush();
    }

    public async Task<WorkerReplay?> PumpAsync(
        Action<WorkerEvent[]> onEvents, Action<WorkerSummary>? onSummary, TimeSpan timeout)
    {
        while (true)
        {
            var message = await ReadMessageAsync(timeout).ConfigureAwait(false);
            switch (message.Type)
            {
                case "events" when message.Events is { Length: > 0 and <= 64 } events:
                    onEvents(events);
                    break;
                case "summary" when message.Summary is { } summary:
                    onSummary?.Invoke(summary);
                    break;
                case "done" when message.Replay is { } replay:
                    return replay;
                default:
                    throw new InvalidDataException("Unknown or invalid Rust capture message.");
            }
        }
    }

    private async Task<WorkerMessage> ReadMessageAsync(TimeSpan timeout)
    {
        string? line = await _stdout.ReadLineAsync().WaitAsync(timeout).ConfigureAwait(false);
        if (line is null)
        {
            var detail = _stderr.IsCompletedSuccessfully ? _stderr.Result.Trim() : string.Empty;
            throw new EndOfStreamException($"Rust capture output closed. {detail}");
        }
        if (line.Length > 192 * 1024)
            throw new InvalidDataException("Rust capture message exceeded the size limit.");
        return JsonSerializer.Deserialize<WorkerMessage>(line, JsonOptions)
            ?? throw new InvalidDataException("Empty Rust capture message.");
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            try { _process.StandardInput.Close(); }
            catch (IOException) { }
            if (!_process.WaitForExit(500))
            {
                try { _process.Kill(); }
                catch (InvalidOperationException) when (_process.HasExited) { }
                _process.WaitForExit(2000);
            }
        }
        finally
        {
            _process.Dispose();
        }
    }

    private sealed record WorkerMessage(string Type, int Version, WorkerEvent[]? Events, WorkerSummary? Summary,
        WorkerReplay? Replay);
}

internal sealed record WorkerEvent(long TriggerQpc, long ProducedQpc, WorkerFlow Event);

internal sealed record WorkerFlow(string Kind, long Trigger, string SourceIp, ushort SourcePort,
    string DestinationIp, ushort DestinationPort, byte Protocol, long Start, long End, bool Inbound,
    int[] Flags, float[] Features, WorkerVerdict Verdict)
{
    public FlowFeatureVector ToFlow(bool localTime)
    {
        if (Flags is not { Length: 5 } || Features is not { Length: 20 }
            || Features.Any(value => !float.IsFinite(value))
            || Kind is not ("immediate" or "expired"))
        {
            throw new InvalidDataException("Invalid Rust flow event.");
        }

        return new FlowFeatureVector
        {
            SourceIp = SourceIp,
            SourcePort = SourcePort,
            DestinationIp = DestinationIp,
            DestinationPort = DestinationPort,
            Protocol = Protocol,
            IsInbound = Inbound,
            FlowStartTime = DecodeTime(Start, localTime),
            FlowEndTime = DecodeTime(End, localTime),
            SynCount = Flags[0],
            AckCount = Flags[1],
            FinCount = Flags[2],
            RstCount = Flags[3],
            PshCount = Flags[4],
            Features = Features,
            PreFilterVerdict = new PreFilterResult
            {
                IsSuspicious = true,
                IsKnownAttack = Verdict.Known,
                IsSpoofedSource = Verdict.Spoofed,
                Description = Verdict.Description,
                AttackType = Verdict.AttackType,
                Aggregate = Verdict.Aggregate,
            }
        };
    }

    private static DateTime DecodeTime(long ticks, bool localTime)
    {
        var utc = DateTime.UnixEpoch.AddTicks(ticks);
        return localTime ? utc.ToLocalTime() : utc;
    }
}

internal sealed record WorkerVerdict(bool Known, bool Spoofed, string? AttackType, string Description,
    BehaviorWindowStats? Aggregate);

internal sealed record WorkerSummary(double PacketsPerSecond, double BytesPerSecond, long Bytes,
    int ActiveFlowCount, double TcpShare, double UdpShare, double IcmpShare, long? DriverDrops,
    int RejectedPackets, long MalformedPackets)
{
    public LiveTrafficSummary ToSummary() => new()
    {
        PacketsPerSecond = PacketsPerSecond,
        BytesPerSecond = BytesPerSecond,
        Bytes = Bytes,
        ActiveFlowCount = ActiveFlowCount,
        TcpShare = TcpShare,
        UdpShare = UdpShare,
        IcmpShare = IcmpShare,
    };
}

internal sealed record WorkerReplay(int Packets, int IpPackets, int CapRejectedPackets, long MalformedPackets,
    int PendingFlows, double? CpuSeconds, long? PeakWorkingSetBytes, double ElapsedSeconds);
