using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.WebUtilities;

var builder = WebApplication.CreateBuilder(args);
if (!builder.Environment.IsDevelopment())
    throw new InvalidOperationException("Site X est un client de démonstration local.");

const string clientId = "site-x";
const string gateway = "http://localhost:5291";
builder.Services.AddHttpClient("gateway", c => c.BaseAddress = new Uri(gateway))
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
builder.Services.AddDistributedMemoryCache();
builder.Services.AddSession(o =>
{
    o.Cookie.Name = "SiteX.Correlation";
    o.Cookie.HttpOnly = true;
    o.Cookie.SameSite = SameSiteMode.Lax;
    o.IdleTimeout = TimeSpan.FromMinutes(5);
});
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(o =>
{
    o.Cookie.Name = "SiteX.Session";
    o.Cookie.SameSite = SameSiteMode.Lax;
    o.LoginPath = "/connexion";
    o.ExpireTimeSpan = TimeSpan.FromMinutes(30);
    o.SlidingExpiration = false;
});
builder.Services.AddAuthorization();
var app = builder.Build();
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers.CacheControl = "no-store";
    ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
    await next();
});
app.UseSession();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", () => Page("Site X", "Identifiez-vous pour ouvrir votre espace privé.",
    "<a href='/connexion'>Se connecter</a>"));
app.MapGet("/connexion", (HttpContext ctx) =>
{
    var state = RandomToken();
    var verifier = RandomToken();
    ctx.Session.SetString("state", state);
    ctx.Session.SetString("verifier", verifier);
    var challenge = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
    return Results.Redirect(QueryHelpers.AddQueryString(gateway + "/connect/authorize",
        new Dictionary<string,string?> { ["client"] = clientId, ["state"] = state, ["challenge"] = challenge }));
});
app.MapGet("/connexion/retour", async (HttpContext ctx, IHttpClientFactory factory, string? state, string? code) =>
{
    var verifier = ctx.Session.GetString("verifier");
    if (state == null || code == null || verifier == null || state != ctx.Session.GetString("state"))
        return Refused();
    ctx.Session.Clear();
    using var http = factory.CreateClient("gateway");
    try
    {
        using var response = await http.PostAsJsonAsync("/connect/exchange",
            new { client = clientId, code, verifier }, ctx.RequestAborted);
        if (!response.IsSuccessStatusCode) return Refused();
        var decision = await response.Content.ReadFromJsonAsync<Decision>(ctx.RequestAborted);
        if (decision?.Client != clientId || string.IsNullOrWhiteSpace(decision.Subject)) return Refused();
        var identity = new ClaimsIdentity(new[] { new Claim(ClaimTypes.NameIdentifier, decision.Subject) },
            CookieAuthenticationDefaults.AuthenticationScheme);
        await ctx.SignInAsync(new ClaimsPrincipal(identity));
        return Results.Redirect("/espace");
    }
    catch (Exception e) when (e is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException)
    {
        return Refused();
    }
});
app.MapGet("/espace", () => Page("Votre espace privé", "Vous êtes connecté au site X.", ""))
    .RequireAuthorization();
app.Run();

static string RandomToken() => WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
static IResult Refused() => Page("Connexion refusée", "Votre connexion au site X n’a pas pu être validée.",
    "<a href='/connexion'>Recommencer la connexion</a>", 403);
static IResult Page(string title, string description, string action, int status = 200) => Results.Content($$"""
    <!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>{{title}} · Site X</title><style>
    body { margin:0; min-height:100svh; display:grid; place-items:center; background:#f1f4f8; font:1rem/1.5 system-ui; color:#192d45 }
    main { background:white; padding:clamp(2rem,7vw,5rem); border-radius:18px; max-width:30rem }
    h1 { margin:0 } a { display:inline-block; background:#203b60; color:white; padding:.65rem 1rem; border-radius:8px }
    </style><main><h1>{{title}}</h1><p>{{description}}</p>{{action}}</main></html>
    """, "text/html; charset=utf-8", statusCode:status);
internal sealed record Decision(string Client, string Subject);
