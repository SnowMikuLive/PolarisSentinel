namespace PolarisSentinel.TrafficCapture.Internal;

internal readonly record struct FlowKey(string IpA, ushort PortA, string IpB, ushort PortB, byte Protocol)
{
    public static FlowKey Create(string ip1, ushort port1, string ip2, ushort port2, byte protocol)
    {
        int comparison = string.CompareOrdinal(ip1, ip2);
        bool ip1IsLower = comparison < 0 || (comparison == 0 && port1 <= port2);
        return ip1IsLower
            ? new FlowKey(ip1, port1, ip2, port2, protocol)
            : new FlowKey(ip2, port2, ip1, port1, protocol);
    }
}
