using System.Globalization;
using Microsoft.Extensions.Logging;
using PolarisSentinel.Core.Interfaces;
using PolarisSentinel.Core.Models;
using PolarisSentinel.Core.Services;

namespace PolarisSentinel.TrafficCapture;

public enum CaptureEngine
{
    CSharp,
    Shadow,
    Rust,
}

public sealed class HybridTrafficCaptureService : ITrafficCaptureService, IDisposable
{
    private readonly object _gate = new();
    private readonly Func<TrafficCaptureService> _managedFactory;
    private readonly TrafficCaptureService _catalog;
    private readonly DetectionRuntimeState _detection;
    private readonly CaptureEngine _engine;
    private readonly string _workerPath;
    private readonly int _idleSeconds;
    private readonly int _summarySeconds;
    private readonly ILogger<HybridTrafficCaptureService> _logger;
    private TrafficCaptureService? _managed;
    private RustCaptureWorker? _worker;
    private CaptureShadowComparison? _comparison;
    private (long? Drops, int Rejected, long Malformed) _lastCounters;

    public HybridTrafficCaptureService(Func<TrafficCaptureService> managedFactory,
        DetectionRuntimeState detection, CaptureEngine engine, string workerPath, int idleSeconds,
        int summarySeconds, ILogger<HybridTrafficCaptureService> logger)
    {
        _managedFactory = managedFactory;
        _catalog = managedFactory();
        _detection = detection;
        _engine = engine;
        _workerPath = workerPath;
        _idleSeconds = idleSeconds;
        _summarySeconds = summarySeconds > 0 ? summarySeconds : 5;
        _logger = logger;
        _detection.HeuristicChanged += OnHeuristicChanged;
    }

    public event EventHandler<FlowFeatureVector>? OnFlowCompleted;
    public event EventHandler<LiveTrafficSummary>? OnLiveTrafficSummary;

    public IEnumerable<NetworkInterfaceInfo> GetAvailableDevices()
    {
        lock (_gate) return _catalog.GetAvailableDevices().ToArray();
    }

    public void Start(string deviceName)
    {
        lock (_gate)
        {
            StopCapture();
            if (_engine == CaptureEngine.CSharp)
            {
                StartManaged(deviceName);
                return;
            }
            if (_engine == CaptureEngine.Shadow)
                StartManaged(deviceName);
            try
            {
                var (captureName, locals) = _catalog.ResolveWorkerDevice(deviceName);
                var args = new[] { "live", captureName, locals.Length == 0 ? "-" : string.Join(',', locals),
                    _detection.HeuristicEnabled ? "true" : "false", _idleSeconds.ToString(CultureInfo.InvariantCulture),
                    _summarySeconds.ToString(CultureInfo.InvariantCulture) };
                var worker = RustCaptureWorker.Start(_workerPath, args);
                _worker = worker;
                _lastCounters = default;
                if (_engine == CaptureEngine.Shadow)
                    _comparison = new CaptureShadowComparison(_logger);
                _logger.LogInformation("Capture engine {Engine} started (Rust worker PID {WorkerId})", _engine, worker.Id);
                _ = Task.Run(() => MonitorAsync(worker, deviceName));
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Rust capture startup failed on {Device}; using C#", deviceName);
                if (_managed is null)
                    StartManaged(deviceName);
            }
        }
    }

    private async Task MonitorAsync(RustCaptureWorker worker, string deviceName)
    {
        try
        {
            var timeout = TimeSpan.FromSeconds(Math.Max(15.0, _summarySeconds * 3.0));
            await worker.PumpAsync(events => Deliver(worker, events), summary => Summarize(worker, summary), timeout)
                .ConfigureAwait(false);
            throw new EndOfStreamException("The live Rust worker ended.");
        }
        catch (Exception ex)
        {
            lock (_gate)
            {
                if (!ReferenceEquals(_worker, worker)) return;
                _logger.LogWarning(ex, "Rust capture stopped on {Device}; using C#", deviceName);
                StopWorker();
                if (_managed is null)
                {
                    try { StartManaged(deviceName); }
                    catch (Exception fallback)
                    {
                        _logger.LogError(fallback, "C# capture fallback failed on {Device}", deviceName);
                    }
                }
            }
        }
    }

    private void Deliver(RustCaptureWorker worker, WorkerEvent[] batch)
    {
        lock (_gate)
        {
            if (!ReferenceEquals(worker, _worker)) return;
            var flows = batch.Select(entry => entry.Event.ToFlow(localTime: true)).ToArray();
            foreach (var flow in flows)
            {
                if (_engine == CaptureEngine.Shadow)
                    _comparison?.Observe(flow, rust: true);
                else
                    OnFlowCompleted?.Invoke(this, flow);
            }
        }
    }

    private void Summarize(RustCaptureWorker worker, WorkerSummary value)
    {
        lock (_gate)
        {
            if (!ReferenceEquals(worker, _worker)) return;
            var counters = (value.DriverDrops, value.RejectedPackets, value.MalformedPackets);
            if (counters != _lastCounters && (value.DriverDrops > 0 || value.RejectedPackets > 0 || value.MalformedPackets > 0))
                _logger.LogWarning("Rust capture counters: {DriverDrops} Npcap drops, {Rejected} capacity rejects, {Malformed} malformed",
                    value.DriverDrops, value.RejectedPackets, value.MalformedPackets);
            _lastCounters = counters;
            if (_engine == CaptureEngine.Shadow)
                _comparison?.Report();
            else
                OnLiveTrafficSummary?.Invoke(this, value.ToSummary());
        }
    }

    private void OnHeuristicChanged(bool enabled)
    {
        lock (_gate)
        {
            if (_worker is null) return;
            try { _worker.SetHeuristics(_detection.HeuristicEnabled); }
            catch (Exception ex)
            {
                // If the channel failed, the monitor owns the one-time fallback transition.
                _logger.LogWarning(ex, "Could not update Rust capture heuristics");
            }
        }
    }

    private void StartManaged(string deviceName)
    {
        var managed = _managedFactory();
        managed.OnFlowCompleted += OnManagedFlow;
        managed.OnLiveTrafficSummary += OnManagedSummary;
        _managed = managed;
        try { managed.Start(deviceName); }
        catch
        {
            StopManaged();
            throw;
        }
    }

    private void OnManagedFlow(object? sender, FlowFeatureVector flow)
    {
        lock (_gate)
        {
            if (!ReferenceEquals(sender, _managed)) return;
            _comparison?.Observe(flow, rust: false);
            OnFlowCompleted?.Invoke(this, flow);
        }
    }

    private void OnManagedSummary(object? sender, LiveTrafficSummary summary)
    {
        lock (_gate)
        {
            if (ReferenceEquals(sender, _managed))
                OnLiveTrafficSummary?.Invoke(this, summary);
        }
    }

    public void Stop()
    {
        lock (_gate) StopCapture();
    }

    private void StopCapture()
    {
        StopWorker();
        StopManaged();
    }

    private void StopWorker()
    {
        var worker = _worker;
        _worker = null;
        _comparison = null;
        if (worker is null) return;
        try { worker.Dispose(); }
        catch (Exception ex) { _logger.LogWarning(ex, "Could not stop Rust capture worker"); }
    }

    private void StopManaged()
    {
        var managed = _managed;
        _managed = null;
        if (managed is null) return;
        managed.OnFlowCompleted -= OnManagedFlow;
        managed.OnLiveTrafficSummary -= OnManagedSummary;
        managed.Dispose();
    }

    public void Dispose()
    {
        _detection.HeuristicChanged -= OnHeuristicChanged;
        Stop();
        _catalog.Dispose();
    }
}
