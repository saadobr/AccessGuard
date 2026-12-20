using AccessGuard.Data;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Caching.Memory;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace AccessGuard.Services;

public sealed class PartnerSite
{
    public string Name { get; set; } = "";
    public string Callback { get; set; } = "";
    public string[] UserIds { get; set; } = [];
    public bool AllowDevelopmentAccounts { get; set; }
}

public sealed record PartnerRequest(string Client, string State, string Challenge);
public sealed record PartnerProof(PartnerRequest Request, string UserId, string Stamp);
public sealed record PartnerPage(string Name, string? Ticket = null, bool SecondFactor = false, string? Error = null);

public sealed class PartnerGateway(IConfiguration config, IWebHostEnvironment env) : IDisposable
{
    // Short-lived, process-local transactions. A restart invalidates outstanding tickets.
    private readonly MemoryCache cache = new(new MemoryCacheOptions { SizeLimit = 10000 });
    private readonly object gate = new();

    public PartnerSite? Site(string id)
    {
        if (!Regex.IsMatch(id, @"\A[a-z0-9-]{1,64}\z")) return null;
        var site = config.GetSection("AccessGuard:Sites:" + id).Get<PartnerSite>();
        if (site == null || string.IsNullOrWhiteSpace(site.Name) ||
            !Uri.TryCreate(site.Callback, UriKind.Absolute, out var uri) ||
            uri.UserInfo.Length > 0 || uri.Fragment.Length > 0 || uri.Query.Length > 0 ||
            !(uri.Scheme == "https" || (env.IsDevelopment() && uri.Scheme == "http" && uri.IsLoopback))) return null;
        return site;
    }

    public bool Admits(PartnerSite site, AppUser user) => user.IsActive &&
        (site.UserIds.Contains(user.Id, StringComparer.Ordinal) ||
         (env.IsDevelopment() && site.AllowDevelopmentAccounts && new Uri(site.Callback).IsLoopback));

    public static bool Token(string? value) =>
        value is { Length: 43 } && Regex.IsMatch(value, @"\A[A-Za-z0-9_-]{43}\z");

    public static string Challenge(string verifier) =>
        WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    public string Issue<T>(string purpose, T data, TimeSpan lifetime) where T : class
    {
        var key = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        cache.Set(purpose + key, data, new MemoryCacheEntryOptions().SetSize(1).SetAbsoluteExpiration(lifetime));
        return key;
    }

    public T? Take<T>(string purpose, string? key, Func<T, bool>? matches = null) where T : class
    {
        if (!Token(key)) return null;
        lock (gate)
        {
            if (!cache.TryGetValue<T>(purpose + key, out var entry) || entry == null ||
                (matches != null && !matches(entry))) return null;
            cache.Remove(purpose + key);
            return entry;
        }
    }

    public void Dispose() => cache.Dispose();
}
