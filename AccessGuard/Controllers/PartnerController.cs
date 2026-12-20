using AccessGuard.Data;
using AccessGuard.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;

namespace AccessGuard.Controllers;

[AllowAnonymous, Route("connect"), EnableRateLimiting("authentication")]
public sealed class PartnerController(PartnerGateway gateway, UserManager<AppUser> users,
    SignInManager<AppUser> signin, BruteForceProtection protection, AuditService audit,
    IWebHostEnvironment environment, AppDbContext db) : Controller
{
    private static readonly TimeSpan LoginLifetime = TimeSpan.FromMinutes(5);
    private bool TransportAllowed => Request.IsHttps ||
        (environment.IsDevelopment() && HttpContext.Connection.RemoteIpAddress is { } ip &&
         System.Net.IPAddress.IsLoopback(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip));

    [HttpGet("authorize")]
    public async Task<IActionResult> Start(string? client, string? state, string? challenge)
    {
        if (!TransportAllowed || gateway.Site(client ?? "") is not { } site ||
            !PartnerGateway.Token(state) || !PartnerGateway.Token(challenge))
            return Denied("Site partenaire", 400);
        if (await protection.GetActiveBlockAsync() != null) return await Blocked(site, "Adresse IP bloquée", 429);
        return LoginPage(site, new PartnerRequest(client!, state!, challenge!));
    }

    [HttpPost("password")]
    public async Task<IActionResult> Password([FromForm] string? ticket, [FromForm] string? email, [FromForm] string? password)
    {
        if (!TransportAllowed || gateway.Take<PartnerRequest>("login", ticket) is not { } request ||
            gateway.Site(request.Client) is not { } site) return Denied("Site partenaire", 400);
        if (await protection.GetActiveBlockAsync() != null) return await Blocked(site, "Adresse IP bloquée", 429);

        var user = email is { Length: > 0 and <= 256 } ? await users.FindByEmailAsync(email.Trim()) : null;
        var result = user is { IsActive: true } && password is { Length: > 0 and <= 256 }
            ? await signin.CheckPasswordSignInAsync(user, password, lockoutOnFailure: true)
            : Microsoft.AspNetCore.Identity.SignInResult.Failed;
        if (!result.Succeeded || user == null)
        {
            var blocked = await protection.RecordFailureAsync(user is { IsActive: true } ?
                BruteForceProtection.PasswordAttempt : BruteForceProtection.RejectedLogin,
                result.IsLockedOut ? "Bloqué" : "Échec", user?.Id ?? "", user?.Email ?? "Compte non authentifié");
            if (blocked != null || result.IsLockedOut || (user != null && await LockedAsync(user.Id)))
                return await Blocked(site, blocked != null ? "Adresse IP bloquée" : "Compte verrouillé", 403, user);
            await audit.WriteAsync("Identifiants refusés", site.Name, "Échec", user?.Id ?? "", user?.Email ?? "Anonyme");
            return LoginPage(site, request, "Connexion refusée. Vérifiez vos identifiants.");
        }

        var proof = new PartnerProof(request, user.Id, user.SecurityStamp!);
        if (await users.GetTwoFactorEnabledAsync(user))
        {
            var next = gateway.Issue("mfa", proof, LoginLifetime);
            return View("Verify", new PartnerPage(site.Name, next, true));
        }
        return await Complete(site, proof);
    }

    [HttpPost("factor")]
    public async Task<IActionResult> Factor([FromForm] string? ticket, [FromForm] string? code)
    {
        if (!TransportAllowed || gateway.Take<PartnerProof>("mfa", ticket) is not { } proof ||
            gateway.Site(proof.Request.Client) is not { } site) return Denied("Site partenaire", 400);
        var user = await VerifiedUser(proof, site);
        if (user == null) return await Blocked(site, "Compte non autorisé", 403);
        if (await protection.GetActiveBlockAsync() != null) return await Blocked(site, "Adresse IP bloquée", 429, user);
        if (code is not { Length: 6 } ||
            !await users.VerifyTwoFactorTokenAsync(user, users.Options.Tokens.AuthenticatorTokenProvider, code))
        {
            var failure = await users.AccessFailedAsync(user);
            var blocked = await protection.RecordFailureAsync(BruteForceProtection.SecondFactorAttempt, "Échec", user.Id, user.Email);
            if (!failure.Succeeded || blocked != null || await LockedAsync(user.Id)) return await Blocked(site, "Blocage après échec du second facteur", 403, user);
            await audit.WriteAsync("Second facteur refusé", site.Name, "Échec", user.Id, user.Email);
            return LoginPage(site, proof.Request, "Code refusé. Recommencez la connexion.");
        }
        if (!(await users.ResetAccessFailedCountAsync(user)).Succeeded) return await Blocked(site, "Validation du compte interrompue", 403, user);
        return await Complete(site, proof);
    }

    private async Task<bool> LockedAsync(string id) =>
        (await users.Users.AsNoTracking().Where(u => u.Id == id).Select(u => u.LockoutEnd).SingleOrDefaultAsync()) > DateTimeOffset.UtcNow;

    private async Task<AppUser?> VerifiedUser(PartnerProof proof, PartnerSite site)
    {
        var user = await users.FindByIdAsync(proof.UserId);
        if (user != null) await db.Entry(user).ReloadAsync();
        return user != null && db.Entry(user).State != EntityState.Detached && gateway.Admits(site, user) && user.SecurityStamp == proof.Stamp &&
            !await users.IsLockedOutAsync(user) ? user : null;
    }

    private async Task<IActionResult> Complete(PartnerSite site, PartnerProof proof)
    {
        var user = await VerifiedUser(proof, site);
        if (user == null) return await Blocked(site, "Compte non autorisé", 403);
        if (await protection.GetActiveBlockAsync() != null) return await Blocked(site, "Adresse IP bloquée", 429, user);
        await audit.WriteAsync("Connexion", BruteForceProtection.AuthResource, target:user.Id, actor:user.Email);
        await audit.WriteAsync("Accès partenaire accordé", site.Name, target:user.Id, actor:user.Email);
        var code = gateway.Issue("grant", proof, TimeSpan.FromSeconds(60));
        return Redirect(QueryHelpers.AddQueryString(site.Callback,
            new Dictionary<string,string?> { ["code"] = code, ["state"] = proof.Request.State }));
    }

    public sealed record ExchangeRequest(string? Client, string? Code, string? Verifier);

    // Server-to-server endpoint: possession of the original verifier is required.
    [HttpPost("exchange"), IgnoreAntiforgeryToken, Consumes("application/json")]
    public async Task<IActionResult> Exchange([FromBody] ExchangeRequest? body)
    {
        if (!TransportAllowed || body == null || !PartnerGateway.Token(body.Verifier) ||
            gateway.Site(body.Client ?? "") is not { } site) return BadRequest();
        var challenge = PartnerGateway.Challenge(body.Verifier!);
        var proof = gateway.Take<PartnerProof>("grant", body.Code,
            grant => grant.Request.Client == body.Client && grant.Request.Challenge == challenge);
        if (proof == null || await VerifiedUser(proof, site) is not { } user) return BadRequest();
        return Ok(new { subject = user.Id, client = proof.Request.Client });
    }

    private IActionResult LoginPage(PartnerSite site, PartnerRequest request, string? error = null) =>
        View("Verify", new PartnerPage(site.Name, gateway.Issue("login", request, LoginLifetime), Error:error));

    private async Task<IActionResult> Blocked(PartnerSite site, string reason, int status, AppUser? user = null)
    {
        await audit.WriteAsync(reason, site.Name, "Bloqué", user?.Id ?? "", user?.Email ?? "Anonyme");
        return Denied(site.Name, status);
    }

    private IActionResult Denied(string name, int status)
    {
        Response.StatusCode = status;
        return View("Verify", new PartnerPage(name));
    }
}
