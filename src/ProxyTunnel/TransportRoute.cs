using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;

namespace ProxyTunnelPrototype;

internal sealed record TransportPath(uint InterfaceIndex,string Source,string Gateway,byte PrefixLength)
{
    public string Describe(string host)=>$"VPS {host}/32: интерфейс {InterfaceIndex}; источник {Source}; шлюз {Gateway}; длина выбранного префикса /{PrefixLength}";
    public bool Matches(Uplink link)=>InterfaceIndex==link.Index&&link.Addresses.Split(',').Contains(Source);
}

// Read-only IP Helper query. Route creation/removal stays with sing-box's
// auto_route + route_exclude_address lifecycle; no persistent OS routes are added.
internal static class TransportRoute
{
    [StructLayout(LayoutKind.Explicit,Size=28)]
    internal struct Address
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(4)] public uint Ipv4;
        public static Address From(string ip)=>new(){Family=2,Ipv4=BitConverter.ToUInt32(IPAddress.Parse(ip).GetAddressBytes())};
        public string Text=>Family==2?new IPAddress(BitConverter.GetBytes(Ipv4)).ToString():"не IPv4";
    }
    [StructLayout(LayoutKind.Sequential,Size=32)]
    internal struct Prefix { public Address Address; public byte Length; }
    [StructLayout(LayoutKind.Sequential)]
    internal struct Row
    {
        public ulong Luid; public uint Index; public Prefix Destination; public Address NextHop;
        public byte SitePrefix; public uint Valid,Preferred,Metric,Protocol;
        public byte Loopback,Autoconfigure,Publish,Immortal; public uint Age,Origin;
    }
    [DllImport("iphlpapi.dll")]
    static extern uint GetBestRoute2(IntPtr luid,uint index,IntPtr source,ref Address destination,uint options,out Row row,out Address bestSource);
    public static TransportPath Read(string host,Uplink expected)
    {
        if(TestContext.Enabled) return new((uint)expected.Index,expected.Addresses.Split(',')[0],expected.Gateways.Split(',')[0],32);
        return ReadNative(host);
    }
    internal static TransportPath ReadNative(string host)
    {
        var destination=Address.From(host);
        var error=GetBestRoute2(IntPtr.Zero,0,IntPtr.Zero,ref destination,0,out var row,out var source);
        if(error!=0) throw new Win32Exception((int)error,"Не удалось прочитать маршрут транспорта VPS");
        return new(row.Index,source.Text,row.NextHop.Text,row.Destination.Length);
    }
}
