using System.Net.Sockets;
using System.IO;

namespace ProxyTunnelPrototype;

internal static class TransportDiagnosticTests
{
    public static int Run()
    {
        var lines=new List<string>();
        void Check(bool value,string label) { lines.Add((value?"PASS: ":"FAIL: ")+label); }
        try
        {
            var ok=TransportDiagnostics.Measure(_=>Task.FromResult("handshake"),CancellationToken.None).GetAwaiter().GetResult();
            Check(ok.State=="ok"&&ok.Detail=="handshake"&&ok.Milliseconds>=0,"Successful probe keeps outcome and measured duration");
            var refused=TransportDiagnostics.Measure(_=>Task.FromException<string>(new SocketException((int)SocketError.ConnectionRefused)),CancellationToken.None).GetAwaiter().GetResult();
            Check(refused.State=="failed"&&refused.Detail.Contains("ConnectionRefused"),"Socket failure remains distinct from timeout");
            var sensitive=TransportDiagnostics.Measure(_=>Task.FromException<string>(new IOException("password=do-not-log")),CancellationToken.None).GetAwaiter().GetResult();
            Check(sensitive.Detail=="ошибка=IOException","Probe errors do not include secret-bearing exception messages");
            var timeout=TransportDiagnostics.Measure(async token=> {await Task.Delay(Timeout.Infinite,token); return "never";},CancellationToken.None,20).GetAwaiter().GetResult();
            Check(timeout.State=="timeout","Deadline is reported as timeout rather than successful connectivity");
            using var cancelled=new CancellationTokenSource(); cancelled.Cancel(); var propagated=false;
            try { TransportDiagnostics.Measure(token=>Task.FromCanceled<string>(token),cancelled.Token).GetAwaiter().GetResult(); } catch(OperationCanceledException) {propagated=true;}
            Check(propagated,"User cancellation propagates and is not reported as transport failure");
            var source=new TaskCompletionSource<string>();
            var bounded=TransportDiagnostics.Measure(_=>source.Task,CancellationToken.None,20).GetAwaiter().GetResult(); source.SetResult("late");
            Check(bounded.State=="timeout","Even an uncooperative probe cannot hold connection startup indefinitely");
            Check(TransportDiagnostics.Describe("TCP",refused).Contains("failed")&&!TransportDiagnostics.Describe("TCP",refused).Contains("password"),"Log line preserves failure classification without raw exception content");
        }
        catch(Exception ex) {lines.Add("FAIL: "+ex);}
        File.WriteAllLines(Path.Combine(AppContext.BaseDirectory,"transport-diagnostic-test.txt"),lines);
        return lines.All(l=>l.StartsWith("PASS:"))?0:1;
    }
}
