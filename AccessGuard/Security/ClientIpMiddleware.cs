using Microsoft.Extensions.Options;
using System.Net;
using System.Net.Sockets;

namespace AccessGuard.Security;

public sealed class ProxyOptions
{
    public bool TrustLoopbackProxies { get; set; } = true;
    public bool TrustPrivateNetworkProxies { get; set; } = true;
    public string[] TrustedProxies { get; set; } = [];
}

public static class ClientIpResolver
{
    private static readonly string[] PriorityHeaders = ["CF-Connecting-IP", "True-Client-IP"];

    public static bool IsTrustedProxy(IPAddress? peer, ProxyOptions options)
    {
        if (peer is null) return false;
        var normalized = Normalize(peer);

        if (options.TrustLoopbackProxies && IPAddress.IsLoopback(normalized))
            return true;

        if (options.TrustPrivateNetworkProxies && IsPrivateNetwork(normalized))
            return true;

        foreach (var entry in options.TrustedProxies)
        {
            if (IPAddress.TryParse(entry?.Trim(), out var configured) && Normalize(configured).Equals(normalized))
                return true;
        }

        return false;
    }

    public static IPAddress? ResolveFromHeaders(IHeaderDictionary headers)
    {
        foreach (var name in PriorityHeaders)
        {
            if (headers.TryGetValue(name, out var values))
            {
                foreach (var value in values)
                {
                    if (TryParseIp(value, out var ip))
                        return ip;
                }
            }
        }

        if (headers.TryGetValue("X-Forwarded-For", out var forwarded))
        {
            foreach (var headerValue in forwarded)
            {
                if (string.IsNullOrWhiteSpace(headerValue)) continue;
                foreach (var part in headerValue.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (TryParseIp(part, out var ip))
                        return ip;
                }
            }
        }

        if (headers.TryGetValue("X-Real-IP", out var realIp))
        {
            foreach (var value in realIp)
            {
                if (TryParseIp(value, out var ip))
                    return ip;
            }
        }

        return null;
    }

    public static bool TryParseIp(string? raw, out IPAddress address)
    {
        address = IPAddress.None;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        var candidate = raw.Trim().Trim('"');
        if (candidate.Equals("unknown", StringComparison.OrdinalIgnoreCase)) return false;

        // Handle [IPv6]:port
        if (candidate.StartsWith('['))
        {
            var closeBracket = candidate.IndexOf(']');
            if (closeBracket > 1)
                candidate = candidate[1..closeBracket];
        }
        else
        {
            // Handle IPv4:port (exactly one colon)
            var firstColon = candidate.IndexOf(':');
            if (firstColon > 0 && firstColon == candidate.LastIndexOf(':'))
                candidate = candidate[..firstColon];
        }

        if (!IPAddress.TryParse(candidate, out var parsed)) return false;
        address = Normalize(parsed);
        return true;
    }

    public static IPAddress Normalize(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static bool IsPrivateNetwork(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            return b[0] == 10
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254);
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = address.GetAddressBytes();
            // Unique local fc00::/7 or link-local fe80::/10
            return (b[0] & 0xFE) == 0xFC || (b[0] == 0xFE && (b[1] & 0xC0) == 0x80);
        }

        return false;
    }
}

public sealed class ClientIpMiddleware(RequestDelegate next, IOptions<ProxyOptions> options)
{
    private readonly ProxyOptions settings = options.Value;

    public Task InvokeAsync(HttpContext context)
    {
        var peer = context.Connection.RemoteIpAddress;
        if (ClientIpResolver.IsTrustedProxy(peer, settings))
        {
            var resolved = ClientIpResolver.ResolveFromHeaders(context.Request.Headers);
            if (resolved is not null)
                context.Connection.RemoteIpAddress = resolved;

            if (context.Request.Headers.TryGetValue("X-Forwarded-Proto", out var protoValues))
            {
                var proto = protoValues.ToString().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault();
                if (string.Equals(proto, "https", StringComparison.OrdinalIgnoreCase))
                    context.Request.Scheme = "https";
                else if (string.Equals(proto, "http", StringComparison.OrdinalIgnoreCase))
                    context.Request.Scheme = "http";
            }
        }

        return next(context);
    }
}
