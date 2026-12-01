using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;

namespace ProxyTunnelPrototype;

internal sealed record TransportCheck(string State,long Milliseconds,string Detail);

internal static class TransportDiagnostics
{
    // Both checks have fixed destinations. Never fetch application pages, account
    // data, or response bodies; never change routes, protection, or proxy settings.
    internal static async Task<TransportCheck> Measure(Func<CancellationToken,Task<string>> probe,CancellationToken token,int timeoutMs=4000)
    {
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(timeoutMs); var watch=Stopwatch.StartNew();
        try { var detail=await probe(limit.Token).WaitAsync(limit.Token); return new("ok",watch.ElapsedMilliseconds,detail); }
        catch(OperationCanceledException) when(token.IsCancellationRequested) { throw; }
        catch(OperationCanceledException) { return new("timeout",watch.ElapsedMilliseconds,"лимит ожидания"); }
        catch(Exception ex)
        {
            var error=ex.GetBaseException();
            return new("failed",watch.ElapsedMilliseconds,error is SocketException socket?"socket="+socket.SocketErrorCode:"ошибка="+error.GetType().Name);
        }
    }
    internal static string Describe(string name,TransportCheck result)=>$"{name}: {result.State}, {result.Milliseconds} мс; {result.Detail}";
    public static async Task<string[]> Capture(string host,int port,Uplink link,int? enginePid,bool armed,CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if(TestContext.Enabled) return ["Диагностика транспорта: изолированный тест, сетевые запросы пропущены."];
        var direct=Measure(async cancel=> {
            using var tcp=new TcpClient(AddressFamily.InterNetwork);
            var source=link.Addresses.Split(',').First(a=>IPAddress.TryParse(a,out var ip)&&ip.AddressFamily==AddressFamily.InterNetwork);
            tcp.Client.Bind(new IPEndPoint(IPAddress.Parse(source),0));
            tcp.Client.SetSocketOption(SocketOptionLevel.IP,(SocketOptionName)31,IPAddress.HostToNetworkOrder(link.Index));
            await tcp.ConnectAsync(IPAddress.Parse(host),port,cancel);
            return "TCP handshake с VPS; без проверки Shadowsocks";
        },token);
        var core=Measure(async cancel=> {
            using var handler=new HttpClientHandler{UseProxy=true,Proxy=new WebProxy("http://127.0.0.1:"+ConfigBuilder.PortBase),AllowAutoRedirect=false};
            using var client=new HttpClient(handler){Timeout=Timeout.InfiniteTimeSpan};
            using var request=new HttpRequestMessage(HttpMethod.Get,"https://1.1.1.1/cdn-cgi/trace"){Version=HttpVersion.Version11,VersionPolicy=HttpVersionPolicy.RequestVersionExact};
            using var response=await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,cancel);
            return "HTTPS через ядро без DNS, HTTP "+(int)response.StatusCode+"; TLS проверен";
        },token);
        await Task.WhenAll(direct,core);
        return [$"Диагностика транспорта: UTC {DateTimeOffset.UtcNow:O}; VPS {host}:{port}; интерфейс {link.Index}; sing-box PID {enginePid?.ToString()??"нет"}; kill switch {(armed?"активен":"неактивен")}",
            "Диагностика транспорта: "+Describe("TCP приложения через выбранный физический интерфейс",await direct),
            "Диагностика транспорта: "+Describe("Зашифрованный HTTPS из sing-box",await core),
            "Диагностика транспорта: TCP handshake не доказывает работу протокола; ошибка HTTPS может относиться к пути VPS → контрольный узел. Прямой fallback для HTTPS отсутствует."];
    }
}
