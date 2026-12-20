using System.Net;
using AccessGuard.Controllers;
using AccessGuard.Data;
using AccessGuard.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Development" });
builder.Logging.ClearProviders();
builder.Configuration.AddInMemoryCollection(new Dictionary<string,string?> {
    ["AccessGuard:Sites:site-x:Name"] = "Site X",
    ["AccessGuard:Sites:site-x:Callback"] = "http://127.0.0.1:5292/connexion/retour",
    ["AccessGuard:Sites:site-x:AllowDevelopmentAccounts"] = "true",
    ["AccessGuard:Sites:restricted:Name"] = "Client restreint",
    ["AccessGuard:Sites:restricted:Callback"] = "https://example.test/callback"
});
var directory = Directory.CreateTempSubdirectory();
try
{
    builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite($"Data Source={directory.FullName}/test.db;Pooling=False"));
    builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
    builder.Services.AddIdentity<AppUser, IdentityRole>().AddEntityFrameworkStores<AppDbContext>().AddDefaultTokenProviders();
    builder.Services.AddControllersWithViews();
    builder.Services.AddHttpContextAccessor();
    builder.Services.AddScoped<AuditService>();
    builder.Services.AddScoped<BruteForceProtection>();
    builder.Services.Configure<BruteForceOptions>(o => o.MaxFailures = 3);
    builder.Services.AddSingleton<PartnerGateway>();
    await using var app = builder.Build();
    using var scope = app.Services.CreateScope();
    var services = scope.ServiceProvider;
    var db = services.GetRequiredService<AppDbContext>();
    await db.Database.MigrateAsync();
    var manager = services.GetRequiredService<UserManager<AppUser>>();
    var user = new AppUser { UserName = "member@example.test", Email = "member@example.test" };
    var password = Guid.NewGuid() + "aA1!";
    Check((await manager.CreateAsync(user,password)).Succeeded, "compte de test");
    var context = new DefaultHttpContext { RequestServices = services };
    context.Connection.RemoteIpAddress = IPAddress.Loopback;
    services.GetRequiredService<IHttpContextAccessor>().HttpContext = context;
    var controller = ActivatorUtilities.CreateInstance<PartnerController>(services);
    controller.ControllerContext = new ControllerContext { HttpContext = context };
    var verifier = PartnerGateway.Challenge("test verifier");
    var state = PartnerGateway.Challenge("test state");

    async Task<string> Start(string site = "site-x") =>
        Model(await controller.Start(site,state,PartnerGateway.Challenge(verifier))).Ticket!;
    async Task<IActionResult> Login(string site = "site-x") =>
        await controller.Password(await Start(site),user.Email,password);
    async Task<string> Grant(IActionResult action)
    {
        var uri = new Uri(((RedirectResult)action).Url!);
        var query = QueryHelpers.ParseQuery(uri.Query);
        Check(uri.GetLeftPart(UriPartial.Path) == "http://127.0.0.1:5292/connexion/retour" && query["state"] == state, "retour enregistré et état");
        var code = query["code"].ToString();
        Check(await controller.Exchange(new("site-x",code,state)) is BadRequestResult, "mauvaise preuve refusée");
        Check(await controller.Exchange(new("restricted",code,verifier)) is BadRequestResult, "autre site refusé");
        Check(await controller.Exchange(new("site-x",code,verifier)) is OkObjectResult, "échange autorisé");
        Check(await controller.Exchange(new("site-x",code,verifier)) is BadRequestResult, "code déjà consommé");
        return code;
    }
    Check(Model(await controller.Start("unknown",state,verifier)).Ticket == null,"site inconnu");
    await Grant(await Login());
    Check(Model(await Login("restricted")).Ticket == null, "compte hors périmètre");
    await manager.ResetAuthenticatorKeyAsync(user);
    await manager.SetTwoFactorEnabledAsync(user,true);
    var factor = Model(await Login());
    Check(factor.SecondFactor, "second facteur obligatoire");
    var token = await manager.GetAuthenticatorKeyAsync(user);
    // ASP.NET Identity validates TOTP but its authenticator provider does not generate codes.
    var otp = AuthenticatorCode(token!);
    db.ChangeTracker.Clear();
    await Grant(await controller.Factor(factor.Ticket,otp));
    Check(Model(await controller.Factor(factor.Ticket,otp)).Ticket == null,"étape A2F déjà consommée");
    var retry = Model(await Login());
    Check(Model(await controller.Factor(retry.Ticket,"invalid")).Error != null,"second facteur refusé");
    for (int i = 0; i < 2; i++) {
        var ticket = await Start();
        await controller.Password(ticket,user.Email,"incorrect");
    }
    Check(Model(await controller.Start("site-x",state,verifier)).Ticket == null,"adresse bloquée");
    Check(await db.AuditEvents.AnyAsync(e => e.Resource == "Site X" && e.Result == "Bloqué"),"blocage attribué au site dans le journal");
}
finally { directory.Delete(true); }

static PartnerPage Model(IActionResult action) => (PartnerPage)((ViewResult)action).Model!;
static void Check(bool ok,string name)
{
    if (!ok) throw new InvalidOperationException(name);
    Console.WriteLine("OK " + name);
}
static string AuthenticatorCode(string base32)
{
    var bits = string.Concat(base32.Select(c => Convert.ToString("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".IndexOf(c),2).PadLeft(5,'0')));
    var key = Enumerable.Range(0,bits.Length/8).Select(i => Convert.ToByte(bits.Substring(i*8,8),2)).ToArray();
    var counter = new byte[8];
    System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(counter,DateTimeOffset.UtcNow.ToUnixTimeSeconds()/30);
    var hash = System.Security.Cryptography.HMACSHA1.HashData(key,counter);
    var index = hash[^1] & 15;
    var number = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(index,4)) & int.MaxValue;
    return (number % 1000000).ToString("D6");
}
