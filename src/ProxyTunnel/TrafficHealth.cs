using System.Net.Sockets;

namespace ProxyTunnelPrototype;

internal sealed class TrafficHealth
{
    readonly object sync=new();
    readonly Queue<TimeSpan> failures=new();
    public void Failure(TimeSpan now) { lock(sync) { Trim(now); failures.Enqueue(now); } }
    public int Recent(TimeSpan now) { lock(sync) { Trim(now); return failures.Count; } }
    void Trim(TimeSpan now) { while(failures.Count>0&&now-failures.Peek()>TimeSpan.FromSeconds(90)) failures.Dequeue(); }
    public static bool IsVpsFailure(string text,string host,int port)
    {
        // Match the exact remote endpoint, including read/write failures of an
        // already established transport. A hostname appearing in a destination
        // or a neighbouring IP/port must not count as a VPS transport failure.
        var target=host+":"+port+":";
        var transport=text.Contains("dial tcp "+target,StringComparison.Ordinal)||
            ((text.Contains("read tcp ",StringComparison.Ordinal)||text.Contains("write tcp ",StringComparison.Ordinal))&&text.Contains("->"+target,StringComparison.Ordinal));
        return transport&&new[]{"timeout","timed out","failed to respond","did not properly respond","unreachable","no route","connectex","invalid argument","forcibly closed","connection reset","aborted"}.Any(s=>text.Contains(s,StringComparison.OrdinalIgnoreCase));
    }
    public static bool IsExpectedClose(Exception error)
    {
        for(Exception? item=error;item!=null;item=item.InnerException)
            if(item is SocketException socket&&socket.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionAborted or SocketError.OperationAborted) return true;
        return false;
    }
}
