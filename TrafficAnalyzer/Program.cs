using AccessGuard.Data;
using AccessGuard.Security;
using AccessGuard.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using System.Globalization;
using System.Net;
using System.Text;

Console.OutputEncoding = Encoding.UTF8;

var options = new TrafficRegulatorOptions();
string? dbPath = null;
int? simulatedHour = null;
bool demoPeak17h = false;
bool verifyMode = false;

for (var i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--db" when i + 1 < args.Length:
            dbPath = args[++i];
            break;
        case "--days" when i + 1 < args.Length && int.TryParse(args[++i], out var days) && days > 0:
            options.LookbackDays = days;
            break;
        case "--hour" when i + 1 < args.Length && int.TryParse(args[++i], out var h) && h is >= 0 and <= 23:
            simulatedHour = h;
            break;
        case "--demo-peak-17h":
            demoPeak17h = true;
            break;
        case "--verify":
            verifyMode = true;
            break;
        case "--help" or "-h":
            PrintHelp();
            return 0;
    }
}

if (verifyMode)
{
    return RunSelfVerification(options);
}

var nowLocal = simulatedHour.HasValue ? DateTime.Today.AddHours(simulatedHour.Value) : DateTime.Now;
var auditCounts = new int[24];
var sourceLabel = "";

if (demoPeak17h)
{
    // Profil de démonstration : faible en journée (09h-16h), forte affluence à partir de 17h
    int[] demo =
    [
        4, 2, 1, 1, 1, 2, 4, 8, 12,
        10, 9, 8, 11, 9, 10, 12, 15,
        92, 118, 105, 76, 48, 22, 10
    ];
    Array.Copy(demo, auditCounts, 24);
    sourceLabel = "Simulation (pic à partir de 17h, faible en journée)";
}
else
{
    var resolvedDb = ResolveDatabasePath(dbPath);
    sourceLabel = resolvedDb;
    if (File.Exists(resolvedDb))
    {
        var dbOptions = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite($"Data Source={resolvedDb};Mode=ReadOnly")
            .Options;
        await using var db = new AppDbContext(dbOptions);
        var fromUtc = DateTime.UtcNow.AddDays(-options.LookbackDays);
        var times = await db.AuditEvents.AsNoTracking()
            .Where(e => e.Time >= fromUtc)
            .Select(e => e.Time)
            .ToListAsync();

        foreach (var utc in times)
        {
            var local = DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToLocalTime();
            auditCounts[local.Hour]++;
        }
    }
    else
    {
        Console.WriteLine($"Attention : base introuvable ({resolvedDb}). Utilisation du profil horaire par défaut.");
    }
}

var snapshot = TrafficRegulator.AnalyzeCounts(auditCounts, new long[24], options, nowLocal);
PrintReport(snapshot, sourceLabel);
return 0;

static void PrintReport(TrafficSnapshot s, string source)
{
    Console.WriteLine("==========================================================================");
    Console.WriteLine("  AccessGuard · Analyseur de trafic & Régulateur de débit horaire");
    Console.WriteLine("==========================================================================");
    Console.WriteLine($"  Source          : {source}");
    Console.WriteLine($"  Mode d’analyse  : {(s.Mode == "adaptatif" ? "Adaptatif (basé sur le trafic réel)" : "Horaire par défaut (échantillons insuffisants)")}");
    Console.WriteLine($"  Volume observé  : {s.TotalObserved} événements sur {s.LookbackDays} jours (moy. {s.AverageHourlyVolume.ToString("0.00", CultureInfo.InvariantCulture)} / h)");
    Console.WriteLine($"  Heure de pic    : {s.PeakHour:00}h00 ({s.PeakVolume} événements)");
    Console.WriteLine($"  Heures chargées : {FormatHours(s.HighTrafficHours)}");
    Console.WriteLine($"  Heures calmes   : {FormatHours(s.LowTrafficHours)}");
    Console.WriteLine("--------------------------------------------------------------------------");
    Console.WriteLine($"  Décision ({s.Current.CurrentHour:00}h) : {s.Current.Reason}");
    Console.WriteLine($"  Débit auth      : {s.Current.PermitLimit} req/{s.Current.WindowSeconds}s  |  Accès global : {s.Current.PermitLimit * 2} req/{s.Current.WindowSeconds}s");
    Console.WriteLine("--------------------------------------------------------------------------");
    Console.WriteLine("  Heure | Volume | Niveau  | Débit auth | Accès global | Trafic");
    Console.WriteLine("  ------+--------+---------+------------+--------------+------------------");

    var maxVol = Math.Max(1L, s.Hours.Max(h => h.TotalVolume));
    foreach (var h in s.Hours)
    {
        var barLen = s.TotalObserved > 0
            ? (int)Math.Round(h.TotalVolume / (double)maxVol * 18)
            : (int)Math.Round(h.PermitLimit / (double)s.Policy.MaxPermitLimit * 18);
        var bar = new string('#', Math.Max(1, barLen));
        var marker = h.Hour == s.Current.CurrentHour ? " <-- heure ciblée"
            : h.Hour == s.PeakHour ? " * PIC" : "";
        Console.WriteLine($"  {h.Label,5} | {h.TotalVolume,6} | {h.Tier,-7} | {h.PermitLimit,4} req/m | {h.PermitLimit * 2,6} req/m | {bar}{marker}");
    }
    Console.WriteLine("==========================================================================");
}

static string FormatHours(int[] hours) =>
    hours.Length == 0 ? "Aucune" : string.Join(", ", hours.Select(h => $"{h:00}h"));

static string ResolveDatabasePath(string? explicitPath)
{
    if (!string.IsNullOrWhiteSpace(explicitPath)) return Path.GetFullPath(explicitPath);

    var candidates = new[]
    {
        Path.Combine(Directory.GetCurrentDirectory(), "AccessGuard", "App_Data", "accessguard.db"),
        Path.Combine(Directory.GetCurrentDirectory(), "App_Data", "accessguard.db"),
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "AccessGuard", "App_Data", "accessguard.db"))
    };

    return candidates.FirstOrDefault(File.Exists) ?? candidates[0];
}

static int RunSelfVerification(TrafficRegulatorOptions options)
{
    // 1. Mode adaptatif avec pic à partir de 17h et faible trafic en journée (10h-15h)
    int[] eveningPeak =
    [
        3, 2, 1, 1, 1, 2, 4, 8, 12,
        8, 6, 5, 7, 6, 8, 10, 14,
        85, 110, 95, 70, 40, 18, 8
    ];
    var snapAt11 = TrafficRegulator.AnalyzeCounts(eveningPeak, new long[24], options, DateTime.Today.AddHours(11));
    var snapAt17 = TrafficRegulator.AnalyzeCounts(eveningPeak, new long[24], options, DateTime.Today.AddHours(17));
    var snapAt18 = TrafficRegulator.AnalyzeCounts(eveningPeak, new long[24], options, DateTime.Today.AddHours(18));

    Check(snapAt17.Mode == "adaptatif", "Le mode adaptatif doit être actif avec suffisamment d’échantillons.");
    Check(snapAt17.PeakHour == 18, $"Le pic doit être détecté à 18h (obtenu {snapAt17.PeakHour}h).");
    Check(snapAt17.Current.Tier == "Pic", $"17h doit être classé en Pic (obtenu {snapAt17.Current.Tier}).");
    Check(snapAt18.Current.PermitLimit == options.MaxPermitLimit, $"À l’heure de pic (18h), le débit doit atteindre {options.MaxPermitLimit} req/min (obtenu {snapAt18.Current.PermitLimit}).");
    Check(snapAt17.Current.PermitLimit > options.BasePermitLimit, $"À 17h, le débit ({snapAt17.Current.PermitLimit}) doit dépasser le débit nominal ({options.BasePermitLimit}).");
    Check(snapAt11.Current.Tier == "Faible", $"11h doit être classé en Faible (obtenu {snapAt11.Current.Tier}).");
    Check(snapAt11.Current.PermitLimit < options.BasePermitLimit, $"En journée calme (11h), le débit ({snapAt11.Current.PermitLimit}) doit être inférieur au nominal ({options.BasePermitLimit}).");
    Check(snapAt17.Current.PermitLimit > snapAt11.Current.PermitLimit, "Le débit à 17h doit être strictement supérieur au débit à 11h.");

    // 2. Mode par défaut (base vide) : pic dès 17h, faible en journée (11h)
    var defaultAt11 = TrafficRegulator.AnalyzeCounts(new int[24], new long[24], options, DateTime.Today.AddHours(11));
    var defaultAt17 = TrafficRegulator.AnalyzeCounts(new int[24], new long[24], options, DateTime.Today.AddHours(17));
    Check(defaultAt17.Mode == "horaire-par-defaut", "Base vide -> mode horaire par défaut.");
    Check(defaultAt17.Current.PermitLimit == options.MaxPermitLimit, "Par défaut à 17h -> débit maximal.");
    Check(defaultAt11.Current.PermitLimit == options.MinPermitLimit, "Par défaut à 11h -> débit minimal.");

    // 3. Enregistrement en direct dans le régulateur
    var reg = new TrafficRegulator(Microsoft.Extensions.Options.Options.Create(options));
    for (var i = 0; i < 40; i++) reg.RecordRequest("/api/auth/login", DateTime.Today.AddHours(17));
    for (var i = 0; i < 2; i++) reg.RecordRequest("/api/auth/login", DateTime.Today.AddHours(11));
    reg.RecomputeFromMemory(DateTime.Today.AddHours(17));
    var live17 = reg.GetCurrentDecision(DateTime.Today.AddHours(17));
    var live11 = reg.GetCurrentDecision(DateTime.Today.AddHours(11));
    Check(live17.PeakHour == 17, $"Le trafic live doit détecter le pic à 17h (obtenu {live17.PeakHour}h).");
    Check(live17.PermitLimit == options.MaxPermitLimit, "Le trafic live à 17h doit pousser le débit au maximum.");
    Check(live11.PermitLimit < options.BasePermitLimit, "Le trafic live faible à 11h doit réduire le débit.");

    // 4. Résolution de l’IP réelle derrière Cloudflare Tunnel / reverse proxy
    var proxyOptions = Microsoft.Extensions.Options.Options.Create(new ProxyOptions());
    var middleware = new ClientIpMiddleware(_ => Task.CompletedTask, proxyOptions);

    var cfCtx = new DefaultHttpContext();
    cfCtx.Connection.RemoteIpAddress = IPAddress.IPv6Loopback;
    cfCtx.Request.Scheme = "http";
    cfCtx.Request.Headers["CF-Connecting-IP"] = "41.140.55.12";
    cfCtx.Request.Headers["X-Forwarded-For"] = "41.140.55.12, 172.70.114.5";
    cfCtx.Request.Headers["X-Forwarded-Proto"] = "https";
    middleware.InvokeAsync(cfCtx).GetAwaiter().GetResult();
    Check(cfCtx.Connection.RemoteIpAddress?.ToString() == "41.140.55.12", "CF-Connecting-IP doit remplacer ::1 derrière cloudflared.");
    Check(cfCtx.Request.Scheme == "https", "X-Forwarded-Proto doit basculer le schéma en https.");

    var ipv6Ctx = new DefaultHttpContext();
    ipv6Ctx.Connection.RemoteIpAddress = IPAddress.Loopback;
    ipv6Ctx.Request.Headers["CF-Connecting-IP"] = "2a01:cb00::42";
    middleware.InvokeAsync(ipv6Ctx).GetAwaiter().GetResult();
    var formattedV6 = IpAddressFormatter.Format(ipv6Ctx.Connection.RemoteIpAddress?.ToString());
    Check(formattedV6.Primary == "2a01:cb00:0000:0000:0000:0000:0000:0042", $"L’IPv6 distante doit être développée (obtenu {formattedV6.Primary}).");

    var xffCtx = new DefaultHttpContext();
    xffCtx.Connection.RemoteIpAddress = IPAddress.Loopback;
    xffCtx.Request.Headers["X-Forwarded-For"] = "196.200.10.20:51234, 172.70.114.5";
    middleware.InvokeAsync(xffCtx).GetAwaiter().GetResult();
    Check(xffCtx.Connection.RemoteIpAddress?.ToString() == "196.200.10.20", "X-Forwarded-For doit extraire la première IP sans le port.");

    var spoofCtx = new DefaultHttpContext();
    spoofCtx.Connection.RemoteIpAddress = IPAddress.Parse("198.51.100.9");
    spoofCtx.Request.Headers["CF-Connecting-IP"] = "1.2.3.4";
    middleware.InvokeAsync(spoofCtx).GetAwaiter().GetResult();
    Check(spoofCtx.Connection.RemoteIpAddress?.ToString() == "198.51.100.9", "Une IP publique directe ne doit pas pouvoir usurper CF-Connecting-IP.");

    Console.WriteLine($"PASS: Analyseur de trafic, régulateur horaire et résolution d’IP réelle vérifiés (11h: {snapAt11.Current.PermitLimit} req/min vs 17h: {snapAt17.Current.PermitLimit} req/min vs pic 18h: {snapAt18.Current.PermitLimit} req/min).");
    return 0;
}

static void Check(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException("ECHEC VERIFICATION: " + message);
}

static void PrintHelp()
{
    Console.WriteLine("Utilisation : dotnet run --project .\\TrafficAnalyzer\\TrafficAnalyzer.csproj -- [options]");
    Console.WriteLine("  --db <chemin>      Chemin vers la base SQLite AccessGuard (par défaut AccessGuard/App_Data/accessguard.db)");
    Console.WriteLine("  --days <n>         Nombre de jours d’historique analysés (par défaut 14)");
    Console.WriteLine("  --hour <0-23>      Simule la décision du régulateur pour une heure précise (ex: --hour 17)");
    Console.WriteLine("  --demo-peak-17h    Affiche une démonstration avec pic à partir de 17h et trafic faible en journée");
    Console.WriteLine("  --verify           Exécute les vérifications automatiques de l’analyseur et du régulateur");
}
