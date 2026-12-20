using AccessGuard.Data;
using System.Net;
using System.Net.Sockets;
using System.Security.Claims;
namespace AccessGuard.Services;

public static class IpAddressFormatter
{
    public const string ExpandedLoopbackV6 = "0000:0000:0000:0000:0000:0000:0000:0001";

    public readonly record struct FormattedIp(string Primary, string? Detail, string FullText);

    public static FormattedIp Format(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return new("", null, "");
        var trimmed = raw.Trim();
        if (!IPAddress.TryParse(trimmed, out var ip)) return new(trimmed, null, trimmed);

        if (ip.IsIPv4MappedToIPv6)
        {
            var v4 = ip.MapToIPv4().ToString();
            return new(v4, null, v4);
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var v4 = ip.ToString();
            return new(v4, null, v4);
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var expanded = ExpandIPv6(ip);
            if (IPAddress.IsLoopback(ip))
                return new("127.0.0.1", expanded, $"127.0.0.1 ({expanded})");
            return new(expanded, null, expanded);
        }

        return new(trimmed, null, trimmed);
    }

    public static string ExpandIPv6(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        if (bytes.Length != 16) return address.ToString();
        var groups = new string[8];
        for (var i = 0; i < 8; i++)
            groups[i] = $"{(bytes[i * 2] << 8) | bytes[i * 2 + 1]:x4}";
        return string.Join(':', groups);
    }
}

public class AuditService(AppDbContext db,IHttpContextAccessor accessor) {
    internal string? ClientIp {
        get {
            var ip=accessor.HttpContext?.Connection.RemoteIpAddress;
            return ip?.IsIPv4MappedToIPv6==true?ip.MapToIPv4().ToString():ip?.ToString();
        }
    }
    public async Task WriteAsync(string action,string resource,string result="Succès",string target="",string? actor=null,DateTime? time=null,DateTime? incidentWindowStart=null) {
        var h=accessor.HttpContext;
        db.AuditEvents.Add(new AuditEvent{Time=time??DateTime.UtcNow,ActorId=h?.User.FindFirstValue(ClaimTypes.NameIdentifier)??"",Actor=actor??h?.User.Identity?.Name??"Anonyme",Action=action,Resource=resource,Result=result,TargetId=target,Ip=ClientIp??"",IncidentWindowStart=incidentWindowStart});
        await db.SaveChangesAsync();
    }
}
