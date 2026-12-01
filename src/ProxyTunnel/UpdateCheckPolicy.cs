using System.IO;

namespace ProxyTunnelPrototype;

internal enum UpdateCheckRoute { Tunnel, Ordinary, Blocked }

internal static class UpdateCheckPolicy
{
    public static UpdateCheckRoute Select(bool connected,bool protectionArmed)=>connected?UpdateCheckRoute.Tunnel:protectionArmed?UpdateCheckRoute.Blocked:UpdateCheckRoute.Ordinary;
    public static void Validate(UpdateCheckRoute route,Func<bool>? ordinaryAllowed)
    {
        if(route is not (UpdateCheckRoute.Tunnel or UpdateCheckRoute.Ordinary or UpdateCheckRoute.Blocked)) throw new IOException("Неизвестный маршрут проверки обновлений.");
        if(route==UpdateCheckRoute.Blocked) throw new IOException("Туннель выключен, а kill switch блокирует интернет. Проверка обновлений не обходит защиту.");
        if(route==UpdateCheckRoute.Ordinary&&ordinaryAllowed?.Invoke()!=true) throw new IOException("Состояние туннеля или защиты изменилось. Повторите проверку обновлений; прямой обход защиты не используется.");
    }
}
