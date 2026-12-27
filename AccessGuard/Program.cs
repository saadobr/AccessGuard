using AccessGuard.Data;
using AccessGuard.Security;
using AccessGuard.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Threading.RateLimiting;

var builder=WebApplication.CreateBuilder(args);
var dataPath=builder.Configuration["AccessGuard:DataPath"]??Path.Combine(builder.Environment.ContentRootPath,"App_Data");
Directory.CreateDirectory(dataPath);
builder.Services.AddDbContext<AppDbContext>(o=>o.UseSqlite(builder.Configuration.GetConnectionString("Default")??$"Data Source={Path.Combine(dataPath,"accessguard.db")}"));
var protection=builder.Services.AddDataProtection().SetApplicationName("AccessGuard").PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(dataPath,"keys")));
if(OperatingSystem.IsWindows())protection.ProtectKeysWithDpapi();
builder.Services.AddIdentity<AppUser,IdentityRole>(o=>{
    o.User.RequireUniqueEmail=true;o.Password.RequiredLength=12;o.Password.RequireDigit=true;o.Password.RequireUppercase=true;o.Password.RequireLowercase=true;o.Password.RequireNonAlphanumeric=true;
    o.Lockout.DefaultLockoutTimeSpan=TimeSpan.FromMinutes(15);o.Lockout.MaxFailedAccessAttempts=5;o.Lockout.AllowedForNewUsers=true;
}).AddEntityFrameworkStores<AppDbContext>().AddUserStore<ProtectedUserStore>().AddDefaultTokenProviders();
builder.Services.ConfigureApplicationCookie(o=>{
    o.LoginPath="/Portal/Login";o.AccessDeniedPath="/Home/Status?code=403";
    o.Cookie.Name="AccessGuard.Session";o.Cookie.HttpOnly=true;o.Cookie.SameSite=SameSiteMode.Lax;
    o.Cookie.SecurePolicy=builder.Environment.IsDevelopment()?CookieSecurePolicy.SameAsRequest:CookieSecurePolicy.Always;
    o.ExpireTimeSpan=TimeSpan.FromMinutes(30);o.SlidingExpiration=true;
    o.Events.OnRedirectToLogin=c=>{if(c.Request.Path.StartsWithSegments("/api")){c.Response.StatusCode=401;return c.Response.WriteAsJsonAsync(new{message="Connexion requise."});}c.Response.Redirect(c.RedirectUri);return Task.CompletedTask;};
    o.Events.OnRedirectToAccessDenied=c=>{if(c.Request.Path.StartsWithSegments("/api")){c.Response.StatusCode=403;return c.Response.WriteAsJsonAsync(new{message="Permission insuffisante."});}c.Response.Redirect(c.RedirectUri);return Task.CompletedTask;};
    o.Events.OnValidatePrincipal=async c=>{
        await SecurityStampValidator.ValidatePrincipalAsync(c);
        if(c.Principal?.Identity?.IsAuthenticated==true){var users=c.HttpContext.RequestServices.GetRequiredService<UserManager<AppUser>>();var user=await users.GetUserAsync(c.Principal);if(user==null||!user.IsActive||await users.IsLockedOutAsync(user)){c.RejectPrincipal();await c.HttpContext.RequestServices.GetRequiredService<SignInManager<AppUser>>().SignOutAsync();}}
    };
});
builder.Services.Configure<SecurityStampValidatorOptions>(o=>o.ValidationInterval=TimeSpan.Zero);
builder.Services.AddAuthorization(o=>{
    o.FallbackPolicy=new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
    foreach(var p in Permissions.All)o.AddPolicy(p,new AuthorizationPolicyBuilder().RequireAuthenticatedUser().AddRequirements(new PermissionRequirement(p)).Build());
});
builder.Services.AddScoped<IAuthorizationHandler,PermissionHandler>();
builder.Services.AddScoped<AuditService>();builder.Services.AddHttpContextAccessor();
builder.Services.AddSingleton<PartnerGateway>();
builder.Services.AddSingleton<TrafficRegulator>();
builder.Services.AddSingleton<AiRiskScoringService>();
builder.Services.AddHostedService<TrafficAnalyzerHostedService>();
builder.Services.AddScoped<BruteForceProtection>();
builder.Services.AddScoped<AuditIncidents>();
builder.Services.AddScoped<IncidentWorkflow>();
builder.Services.AddScoped<ISecurityAnalytics>(services =>
    new SecurityAnalyticsProxy(
        ActivatorUtilities.CreateInstance<SecurityAnalytics>(services),
        services.GetRequiredService<IAuthorizationService>(),
        services.GetRequiredService<IHttpContextAccessor>()));
builder.Services.AddOptions<ProxyOptions>().BindConfiguration("AccessGuard:Proxy");
builder.Services.AddOptions<BruteForceOptions>().BindConfiguration("AccessGuard:BruteForce")
    .Validate(o=>o.MaxFailures>0&&o.WindowSeconds>0&&o.BlockSeconds>0,"Les seuils et durées de protection doivent être positifs.")
    .Validate(o=>o.DistributedMinIps>=2&&o.DistributedMaxFailures>=o.DistributedMinIps,"La détection distribuée doit couvrir au moins deux IP et autant d’échecs que d’IP.")
    .Validate(o=>o.SprayMinAccounts>=2,"La détection multi-comptes doit couvrir au moins deux comptes.")
    .ValidateOnStart();
builder.Services.AddOptions<TrafficRegulatorOptions>().BindConfiguration("AccessGuard:TrafficRegulator")
    .Validate(o=>o.WindowSeconds>0&&o.LookbackDays>0&&o.RefreshIntervalSeconds>=5,"La fenêtre et l’intervalle du régulateur de débit doivent être positifs.")
    .Validate(o=>o.MinPermitLimit>0&&o.MinPermitLimit<=o.BasePermitLimit&&o.BasePermitLimit<=o.HighPermitLimit&&o.HighPermitLimit<=o.MaxPermitLimit,"Les paliers de débit doivent être croissants et positifs.")
    .Validate(o=>o.DefaultPeakStartHour is >=0 and <=23&&o.DefaultPeakEndHour is >=0 and <=23&&o.DefaultLowStartHour is >=0 and <=23&&o.DefaultLowEndHour is >=0 and <=23,"Les heures par défaut doivent être comprises entre 0 et 23.")
    .ValidateOnStart();
builder.Services.AddAntiforgery(o=>{o.HeaderName="X-CSRF-TOKEN";o.Cookie.Name="AccessGuard.Csrf";o.Cookie.SameSite=SameSiteMode.Strict;o.Cookie.SecurePolicy=builder.Environment.IsDevelopment()?CookieSecurePolicy.SameAsRequest:CookieSecurePolicy.Always;});
builder.Services.AddControllersWithViews(o=>o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()));
builder.Services.AddRateLimiter(o=>{
    o.RejectionStatusCode=429;
    o.OnRejected=async(c,t)=>{
        var decision=c.HttpContext.RequestServices.GetRequiredService<TrafficRegulator>().GetCurrentDecision();
        c.HttpContext.Response.StatusCode=429;
        c.HttpContext.Response.Headers.RetryAfter=decision.WindowSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
        c.HttpContext.Response.Headers["X-RateLimit-Limit"]=decision.PermitLimit.ToString(System.Globalization.CultureInfo.InvariantCulture);
        c.HttpContext.Response.Headers["X-Traffic-Tier"]=decision.Tier=="Élevé"?"Eleve":decision.Tier;
        if (c.HttpContext.Request.Path.StartsWithSegments("/connect") && c.HttpContext.Request.Path != "/connect/exchange")
        {
            await Results.Content("""
                <!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
                <title>Accès refusé · AccessGuard</title><link rel="stylesheet" href="/css/partner.css">
                <main><section><h1>Accès refusé</h1><p>Trop de tentatives. Réessayez dans une minute depuis votre site.</p></section>
                <footer lang="en">Secured by AccessGuard</footer></main></html>
                """, "text/html; charset=utf-8", statusCode:429).ExecuteAsync(c.HttpContext);
            return;
        }
        await c.HttpContext.Response.WriteAsJsonAsync(new{message=$"Débit maximal atteint ({decision.PermitLimit} req/{decision.WindowSeconds}s, trafic {decision.Tier.ToLowerInvariant()}). Réessayez dans une minute.",limit=decision.PermitLimit,tier=decision.Tier,hour=decision.CurrentHour},t);
    };
    o.GlobalLimiter=PartitionedRateLimiter.Create<HttpContext,string>(h=>{
        if(!TrafficRegulator.ShouldTrack(h.Request.Path))return RateLimitPartition.GetNoLimiter("static");
        var decision=h.RequestServices.GetRequiredService<TrafficRegulator>().GetCurrentDecision();
        var accessLimit=decision.PermitLimit*2;
        var ip=h.Connection.RemoteIpAddress?.ToString()??"local";
        return RateLimitPartition.GetFixedWindowLimiter($"access:{ip}:{decision.CurrentHour}:{accessLimit}",_=>new FixedWindowRateLimiterOptions{PermitLimit=accessLimit,Window=TimeSpan.FromSeconds(decision.WindowSeconds),QueueLimit=0});
    });
    o.AddPolicy("authentication",h=>{
        var decision=h.RequestServices.GetRequiredService<TrafficRegulator>().GetCurrentDecision();
        var ip=h.Connection.RemoteIpAddress?.ToString()??"local";
        return RateLimitPartition.GetFixedWindowLimiter($"auth:{ip}:{decision.CurrentHour}:{decision.PermitLimit}",_=>new FixedWindowRateLimiterOptions{PermitLimit=decision.PermitLimit,Window=TimeSpan.FromSeconds(decision.WindowSeconds),QueueLimit=0});
    });
});
var app=builder.Build();
await DbInitializer.InitializeAsync(app.Services);
app.UseMiddleware<ClientIpMiddleware>();
if(!app.Environment.IsDevelopment()){app.UseExceptionHandler("/Home/Error");app.UseHsts();}
app.Use(async(h,next)=>{h.Response.Headers["X-Content-Type-Options"]="nosniff";h.Response.Headers["Referrer-Policy"]="same-origin";h.Response.Headers["X-Frame-Options"]="DENY";h.Response.Headers.CacheControl="no-store";await next();});
app.UseStatusCodePagesWithReExecute("/Home/Status","?code={0}");
if(!app.Environment.IsDevelopment())app.UseHttpsRedirection();
app.UseRouting();
app.Use(async(h,next)=>{
    var regulator=h.RequestServices.GetRequiredService<TrafficRegulator>();
    regulator.RecordRequest(h.Request.Path);
    if(TrafficRegulator.ShouldTrack(h.Request.Path)){
        var decision=regulator.GetCurrentDecision();
        h.Response.Headers["X-RateLimit-Limit"]=decision.PermitLimit.ToString(System.Globalization.CultureInfo.InvariantCulture);
        h.Response.Headers["X-Traffic-Tier"]=decision.Tier=="Élevé"?"Eleve":decision.Tier;
        h.Response.Headers["X-Traffic-Peak-Hour"]=$"{decision.PeakHour:00}h";
    }
    await next();
});
app.UseRateLimiter();app.UseAuthentication();
app.Use(async(h,next)=>{await next();if(h.Response.StatusCode==403&&h.User.Identity?.IsAuthenticated==true&&h.Request.Path.StartsWithSegments("/api"))await h.RequestServices.GetRequiredService<AuditService>().WriteAsync("Accès refusé",h.Request.Path,"Refusé");});
app.UseAuthorization();
app.MapStaticAssets().AllowAnonymous();

app.MapControllers();

app.MapControllerRoute(
    "default",
    "{controller=Home}/{action=Index}/{id?}"
).WithStaticAssets();

app.Run();
public partial class Program { }
