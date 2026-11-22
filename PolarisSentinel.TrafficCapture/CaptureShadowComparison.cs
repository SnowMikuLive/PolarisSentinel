using Microsoft.Extensions.Logging;
using PolarisSentinel.Core.Models;

namespace PolarisSentinel.TrafficCapture;

internal sealed class CaptureShadowComparison(ILogger logger)
{
    private const int PendingLimit = 2048;
    private readonly Dictionary<FlowIdentity, Queue<FlowFeatureVector>> _managed = new();
    private readonly Dictionary<FlowIdentity, Queue<FlowFeatureVector>> _rust = new();
    private int _pending;
    private int _matched;
    private int _differentFeatures;
    private int _omitted;
    private DateTime _lastReport = DateTime.UtcNow;

    // Called under the capture router lock. Matching does not depend on the independent handle's
    // packet timestamps or on the order of threaded callbacks.
    public void Observe(FlowFeatureVector flow, bool rust)
    {
        var identity = new FlowIdentity(flow.SourceIp, flow.SourcePort, flow.DestinationIp,
            flow.DestinationPort, flow.Protocol, flow.IsInbound, flow.PreFilterVerdict?.AttackType,
            flow.PreFilterVerdict?.IsKnownAttack == true, flow.PreFilterVerdict?.IsSpoofedSource == true);
        var other = rust ? _managed : _rust;
        if (other.TryGetValue(identity, out var matches))
        {
            var reference = matches.Dequeue();
            if (matches.Count == 0) other.Remove(identity);
            _pending--;
            _matched++;
            if (!flow.Features.SequenceEqual(reference.Features)) _differentFeatures++;
        }
        else if (_pending < PendingLimit)
        {
            var own = rust ? _rust : _managed;
            if (!own.TryGetValue(identity, out var events))
            {
                events = new Queue<FlowFeatureVector>();
                own.Add(identity, events);
            }
            events.Enqueue(flow);
            _pending++;
        }
        else
        {
            _omitted++;
        }
    }

    public void Report()
    {
        var now = DateTime.UtcNow;
        if (now - _lastReport < TimeSpan.FromSeconds(10)) return;
        int managedOnly = _managed.Values.Sum(events => events.Count);
        logger.LogInformation(
            "Capture shadow window: {Matched} paired, {Different} feature differences, {ManagedOnly} C# only, {RustOnly} Rust only, {Omitted} over sample limit",
            _matched, _differentFeatures, managedOnly, _pending - managedOnly, _omitted);
        _managed.Clear();
        _rust.Clear();
        _pending = _matched = _differentFeatures = _omitted = 0;
        _lastReport = now;
    }

    private readonly record struct FlowIdentity(string SourceIp, ushort SourcePort, string DestinationIp,
        ushort DestinationPort, byte Protocol, bool Inbound, string? AttackType, bool Known, bool Spoofed);
}
