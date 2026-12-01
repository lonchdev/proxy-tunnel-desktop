using System.IO;
using System.Net;
using System.Net.Http;

namespace ProxyTunnelPrototype;

internal static class UpdateCheckTests
{
    sealed class Handler(Func<HttpRequestMessage,HttpResponseMessage> respond):HttpMessageHandler
    {
        public int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)
        { Calls++; return Task.FromResult(respond(request)); }
    }
    public static int Run()
    {
        var lines=new List<string>();
        void Check(bool ok,string name){if(!ok)throw new Exception(name);lines.Add("PASS: "+name);}
        bool Reject(Action action){try{action();return false;}catch(IOException){return true;}}
        try
        {
            Check(UpdateCheckPolicy.Select(false,false)==UpdateCheckRoute.Ordinary,"Disconnected and unblocked check uses ordinary internet");
            Check(UpdateCheckPolicy.Select(false,true)==UpdateCheckRoute.Blocked,"Disconnected check cannot bypass an active kill switch");
            Check(UpdateCheckPolicy.Select(true,true)==UpdateCheckRoute.Tunnel&&UpdateCheckPolicy.Select(true,false)==UpdateCheckRoute.Tunnel,"A connected tunnel is always used, regardless of guard setting");
            Check(Reject(()=>UpdateCheckPolicy.Validate(UpdateCheckRoute.Blocked,()=>true)),"Blocked policy cannot be overridden by a direct permit callback");
            Check(Reject(()=>UpdateCheckPolicy.Validate(UpdateCheckRoute.Ordinary,null))&&Reject(()=>UpdateCheckPolicy.Validate(UpdateCheckRoute.Ordinary,()=>false)),"Ordinary requests require an explicit current-state permit");
            Check(Reject(()=>UpdateCheckPolicy.Validate((UpdateCheckRoute)99,()=>true)),"Unknown route values are rejected");
            UpdateCheckPolicy.Validate(UpdateCheckRoute.Ordinary,()=>true);
            Check(true,"Ordinary check is permitted when the tunnel and protection are off");
            using(var handler=Updates.CheckHandler(UpdateCheckRoute.Ordinary))
            { Check(!handler.UseProxy&&handler.Proxy==null,"Offline tunnel check does not use a dead localhost or system HTTP proxy"); Check(!handler.AllowAutoRedirect&&handler.ServerCertificateCustomValidationCallback==null,"Ordinary check retains explicit redirects and default TLS validation"); }
            using(var handler=Updates.CheckHandler(UpdateCheckRoute.Tunnel))
            { Check(handler.UseProxy&&handler.Proxy!.GetProxy(new Uri("https://api.github.com"))!.IsLoopback,"Connected check remains bound to the local tunnel proxy"); }
            Check(Reject(()=>{using var handler=Updates.CheckHandler(UpdateCheckRoute.Blocked);}),"Blocked route cannot construct an HTTP handler");
            var url="https://api.github.com/repos/"+Updates.Repository+"/releases/latest";
            using(var handler=new Handler(_=>new(HttpStatusCode.OK)))
            using(var client=new HttpClient(handler))
            {
                Check(Reject(()=>Updates.Request(client,url,CancellationToken.None,()=>UpdateCheckPolicy.Validate(UpdateCheckRoute.Ordinary,()=>false)).GetAwaiter().GetResult())&&handler.Calls==0,"Blocked ordinary check sends no HTTP request");
            }
            bool allowed=true;
            using(var handler=new Handler(_=>{allowed=false;return new(HttpStatusCode.Redirect){Headers={Location=new Uri("https://release-assets.githubusercontent.com/asset")}};}))
            using(var client=new HttpClient(handler))
            {
                Check(Reject(()=>Updates.Request(client,url,CancellationToken.None,()=>UpdateCheckPolicy.Validate(UpdateCheckRoute.Ordinary,()=>allowed)).GetAwaiter().GetResult())&&handler.Calls==1,"Protection/state change blocks the next redirect without switching routes");
            }
            int validated=0;
            using(var handler=new Handler(request=>request.RequestUri!.Host=="api.github.com"?new(HttpStatusCode.Redirect){Headers={Location=new Uri("https://release-assets.githubusercontent.com/asset")}}:new(HttpStatusCode.OK)))
            using(var client=new HttpClient(handler))
            using(var response=Updates.Request(client,url,CancellationToken.None,()=>{validated++;UpdateCheckPolicy.Validate(UpdateCheckRoute.Ordinary,()=>true);}).GetAwaiter().GetResult())
            { Check(handler.Calls==2&&validated==2&&response.IsSuccessStatusCode,"Each permitted redirect rechecks the ordinary-route guard"); }
            using(var handler=new Handler(_=>throw new HttpRequestException("fixture tunnel unavailable")))
            using(var client=new HttpClient(handler))
            {
                bool failed=false;try{Updates.Request(client,url,CancellationToken.None).GetAwaiter().GetResult();}catch(HttpRequestException){failed=true;}
                Check(failed&&handler.Calls==1,"Tunnel request failure has no silent direct fallback");
            }
            using(var handler=new Handler(_=>new(HttpStatusCode.OK)))
            using(var client=new HttpClient(handler))
            {
                Check(Reject(()=>Updates.Request(client,"https://example.com/redirect",CancellationToken.None).GetAwaiter().GetResult())&&handler.Calls==0,"Off-origin URLs are refused before sending a request");
                using var cancel=new CancellationTokenSource();cancel.Cancel();bool cancelled=false;
                try{Updates.Request(client,url,cancel.Token).GetAwaiter().GetResult();}catch(OperationCanceledException){cancelled=true;}
                Check(cancelled&&handler.Calls==0,"Cancellation prevents an outgoing request");
            }
            File.WriteAllLines(Path.Combine(AppContext.BaseDirectory,"update-check-test.txt"),lines);return 0;
        }
        catch(Exception ex){lines.Add("FAILED: "+ex);File.WriteAllLines(Path.Combine(AppContext.BaseDirectory,"update-check-test.txt"),lines);return 1;}
    }
}
