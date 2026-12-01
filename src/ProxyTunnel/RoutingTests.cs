using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace ProxyTunnelPrototype;

internal static class RoutingTests
{
    public static int Run()
    {
        var lines=new List<string>();
        void Check(bool ok,string name) { if(!ok) throw new Exception(name); lines.Add("PASS: "+name); }
        try
        {
            var link=new Uplink("wifi","Wi-Fi",8,"192.168.1.107","192.168.1.1");
            Check(Marshal.SizeOf<TransportRoute.Address>()==28&&Marshal.SizeOf<TransportRoute.Prefix>()==32&&Marshal.SizeOf<TransportRoute.Row>()==104,"IP Helper structures match Windows ABI sizes");
            Check(Marshal.OffsetOf<TransportRoute.Row>("Destination").ToInt32()==12&&Marshal.OffsetOf<TransportRoute.Row>("NextHop").ToInt32()==44&&Marshal.OffsetOf<TransportRoute.Row>("Age").ToInt32()==96,"IP Helper row field offsets match the native API");
            Check(TransportRoute.Address.From("203.0.113.10").Text=="203.0.113.10","IPv4 native storage preserves address byte order");
            var loopback=TransportRoute.ReadNative("127.0.0.1");
            Check(loopback.InterfaceIndex>0&&loopback.Source=="127.0.0.1","Native GetBestRoute2 correctly reads loopback without creating routes or sending packets");
            Check(new TransportPath(8,"192.168.1.107","192.168.1.1",32).Matches(link),"Physical endpoint route is accepted");
            Check(!new TransportPath(53,"10.6.7.1","10.6.7.2",1).Matches(link),"Foreign VPN route is rejected");
            Check(!new TransportPath(8,"172.29.97.1","172.29.97.2",0).Matches(link),"TUN source address cannot masquerade as the physical uplink");
            var s=new Settings{Host="203.0.113.10"};
            foreach(var all in new[]{true,false})
            {
                s.AllTraffic=all;
                using var d=JsonDocument.Parse(ConfigBuilder.Client(s,Convert.ToBase64String(new byte[16]),true,link.Name));
                var root=d.RootElement; var tun=root.GetProperty("inbounds").EnumerateArray().Single(i=>i.GetProperty("tag").GetString()=="tun");
                var excluded=tun.GetProperty("route_exclude_address");
                Check(excluded.GetArrayLength()==1&&excluded[0].GetString()==s.Host+"/32","Only the VPS endpoint is excluded from TUN routes, all="+all);
                Check(tun.GetProperty("strict_route").GetBoolean()&&root.GetProperty("outbounds")[0].GetProperty("bind_interface").GetString()==link.Name,"Strict routing and physical transport binding retained, all="+all);
                var rules=root.GetProperty("route").GetProperty("rules").EnumerateArray().ToArray();
                var resolve=Array.FindIndex(rules,r=>r.GetProperty("action").GetString()=="resolve");
                var diagnostic=Array.FindIndex(rules,r=>r.TryGetProperty("inbound",out _));
                Check(resolve>=0&&resolve<diagnostic&&rules[resolve].GetProperty("strategy").GetString()=="ipv4_only","Diagnostic domains also resolve to IPv4 before proxy routing, all="+all);
                Check(rules.Any(r=>r.TryGetProperty("ip_version",out var ip)&&ip.GetInt32()==6&&r.GetProperty("action").GetString()=="reject"),"Literal IPv6 cannot escape through a direct fallback, all="+all);
            }
            var read="connection download closed: read tcp 192.168.1.107:58010->203.0.113.10:24443: wsarecv: A connection attempt failed because the connected party did not properly respond after a period of time";
            Check(TrafficHealth.IsVpsFailure(read,s.Host,24443),"Established VPS read timeout is counted");
            Check(TrafficHealth.IsVpsFailure("write tcp 192.168.1.107:58010->203.0.113.10:24443: connection reset by peer",s.Host,24443),"Established VPS write reset is counted");
            Check(!TrafficHealth.IsVpsFailure(read.Replace("24443:","244430:"),s.Host,24443)&&!TrafficHealth.IsVpsFailure(read.Replace(s.Host,"203.0.113.100"),s.Host,24443),"Neighbouring addresses and ports do not generate false incidents");
            Check(!TrafficHealth.IsVpsFailure("connection: client closed read tcp 192.168.1.107:5->203.0.113.10:24443: EOF",s.Host,24443),"Orderly EOF is not treated as a VPS transport failure");
            var plan=KillSwitch.Plan(s);
            Check(plan.Any(r=>!r.Permit&&r.Name=="block public IPv4")&&plan.Any(r=>!r.Permit&&r.Name=="block public IPv6"),"Persistent public IPv4 and IPv6 blocks remain in the protection plan");
            File.WriteAllLines(Path.Combine(AppContext.BaseDirectory,"routing-test.txt"),lines); return 0;
        }
        catch(Exception ex) { lines.Add("FAILED: "+ex); File.WriteAllLines(Path.Combine(AppContext.BaseDirectory,"routing-test.txt"),lines); return 1; }
    }
}
