using AccessGuard.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AccessGuard.Services;

public sealed class TrafficRegulatorOptions
{
    public int WindowSeconds { get; set; } = 60;
    public int MinPermitLimit { get; set; } = 30;
    public int BasePermitLimit { get; set; } = 60;
    public int HighPermitLimit { get; set; } = 120;
    public int MaxPermitLimit { get; set; } = 180;
    public int LookbackDays { get; set; } = 14;
    public int RefreshIntervalSeconds { get; set; } = 30;
    public int MinSamplesForAdaptive { get; set; } = 20;
    public int DefaultPeakStartHour { get; set; } = 17;
    public int DefaultPeakEndHour { get; set; } = 21;
    public int DefaultLowStartHour { get; set; } = 9;
    public int DefaultLowEndHour { get; set; } = 16;
    public double PeakThresholdRatio { get; set; } = 1.5;
    public double HighThresholdRatio { get; set; } = 1.15;
    public double LowThresholdRatio { get; set; } = 0.75;
}

public sealed record HourlyTrafficPoint(
    int Hour,
    string Label,
    int AuditEvents,
    long LiveRequests,
    long TotalVolume,
    string Tier,
    int PermitLimit);

public sealed record TrafficDecision(
    int CurrentHour,
    string Tier,
    int PermitLimit,
    int WindowSeconds,
    int PeakHour,
    long PeakVolume,
    string Mode,
    string Reason);

public sealed record TrafficSnapshot(
    DateTime AnalyzedAtUtc,
    string TimeZone,
    string Mode,
    int LookbackDays,
    long TotalObserved,
    double AverageHourlyVolume,
    int PeakHour,
    long PeakVolume,
    int[] HighTrafficHours,
    int[] LowTrafficHours,
    TrafficDecision Current,
    HourlyTrafficPoint[] Hours,
    TrafficRegulatorPolicy Policy);

public sealed record TrafficRegulatorPolicy(
    int WindowSeconds,
    int MinPermitLimit,
    int BasePermitLimit,
    int HighPermitLimit,
    int MaxPermitLimit,
    int MinSamplesForAdaptive,
    int DefaultPeakStartHour,
    int DefaultPeakEndHour,
    int DefaultLowStartHour,
    int DefaultLowEndHour);

public sealed class TrafficRegulator
{
    private readonly TrafficRegulatorOptions options;
    private readonly long[] liveHourlyCounts = new long[24];
    private int[] lastAuditCounts = new int[24];
    private volatile TrafficSnapshot snapshot;

    public TrafficRegulator(IOptions<TrafficRegulatorOptions> options)
    {
        this.options = options.Value;
        snapshot = AnalyzeCounts(new int[24], new long[24], this.options, DateTime.Now);
    }

    public TrafficRegulatorOptions Options => options;

    public void RecordRequest(PathString path, DateTime? nowLocal = null)
    {
        if (!ShouldTrack(path)) return;
        var hour = (nowLocal ?? DateTime.Now).Hour;
        Interlocked.Increment(ref liveHourlyCounts[hour]);
    }

    public TrafficDecision GetCurrentDecision(DateTime? nowLocal = null)
    {
        var current = snapshot;
        var now = nowLocal ?? DateTime.Now;
        var point = current.Hours[now.Hour];
        return BuildDecision(point, current.PeakHour, current.PeakVolume, current.Mode, options.WindowSeconds);
    }

    public TrafficSnapshot GetSnapshot(DateTime? nowLocal = null)
    {
        var current = snapshot;
        var now = nowLocal ?? DateTime.Now;
        if (current.Current.CurrentHour == now.Hour) return current;

        var decision = BuildDecision(current.Hours[now.Hour], current.PeakHour, current.PeakVolume, current.Mode, options.WindowSeconds);
        return current with { Current = decision };
    }

    public async Task<TrafficSnapshot> RefreshAsync(AppDbContext db, CancellationToken cancellationToken = default)
    {
        var fromUtc = DateTime.UtcNow.AddDays(-options.LookbackDays);
        var timestamps = await db.AuditEvents.AsNoTracking()
            .Where(e => e.Time >= fromUtc)
            .Select(e => e.Time)
            .ToListAsync(cancellationToken);

        var auditCounts = new int[24];
        foreach (var utc in timestamps)
        {
            var local = DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToLocalTime();
            auditCounts[local.Hour]++;
        }

        lastAuditCounts = auditCounts;
        var liveCopy = SnapshotLiveCounts();
        var updated = AnalyzeCounts(auditCounts, liveCopy, options, DateTime.Now);
        snapshot = updated;
        return updated;
    }

    public TrafficSnapshot RecomputeFromMemory(DateTime? nowLocal = null)
    {
        var updated = AnalyzeCounts(lastAuditCounts, SnapshotLiveCounts(), options, nowLocal ?? DateTime.Now);
        snapshot = updated;
        return updated;
    }

    private long[] SnapshotLiveCounts()
    {
        var copy = new long[24];
        for (var h = 0; h < 24; h++)
            copy[h] = Interlocked.Read(ref liveHourlyCounts[h]);
        return copy;
    }

    public static bool ShouldTrack(PathString path)
    {
        var value = path.Value;
        if (string.IsNullOrEmpty(value)) return false;
        if (value.StartsWith("/api/audit/traffic", StringComparison.OrdinalIgnoreCase)) return false;
        if (value.StartsWith("/css/", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("/js/", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("/images/", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("/fonts/", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("/lib/", StringComparison.OrdinalIgnoreCase)
            || value.Equals("/favicon.ico", StringComparison.OrdinalIgnoreCase))
            return false;
        return true;
    }

    public static TrafficSnapshot AnalyzeCounts(
        int[] auditCounts,
        long[] liveCounts,
        TrafficRegulatorOptions options,
        DateTime nowLocal)
    {
        if (auditCounts.Length != 24 || liveCounts.Length != 24)
            throw new ArgumentException("Les tableaux horaires doivent contenir exactement 24 entrées.");

        var totals = new long[24];
        long totalObserved = 0;
        for (var h = 0; h < 24; h++)
        {
            totals[h] = auditCounts[h] + liveCounts[h];
            totalObserved += totals[h];
        }

        var adaptive = totalObserved >= options.MinSamplesForAdaptive;
        var mode = adaptive ? "adaptatif" : "horaire-par-defaut";
        var average = totalObserved / 24.0;

        var peakHour = options.DefaultPeakStartHour;
        long peakVolume = 0;
        if (totalObserved > 0)
        {
            peakHour = 0;
            peakVolume = totals[0];
            for (var h = 1; h < 24; h++)
            {
                if (totals[h] > peakVolume)
                {
                    peakVolume = totals[h];
                    peakHour = h;
                }
            }
        }

        var hours = new HourlyTrafficPoint[24];
        var highHours = new List<int>();
        var lowHours = new List<int>();

        for (var h = 0; h < 24; h++)
        {
            string tier;
            int limit;

            if (adaptive)
            {
                var ratio = average > 0 ? totals[h] / average : 1.0;
                var peakShare = peakVolume > 0 ? (double)totals[h] / peakVolume : 0.0;

                if (h == peakHour || (ratio >= options.PeakThresholdRatio && peakShare >= 0.65))
                {
                    tier = "Pic";
                    var proximity = Math.Clamp((peakShare - 0.65) / 0.35, 0.0, 1.0);
                    limit = LerpInt(options.HighPermitLimit, options.MaxPermitLimit, h == peakHour ? 1.0 : proximity);
                }
                else if (ratio >= options.HighThresholdRatio && peakShare >= 0.40)
                {
                    tier = "Élevé";
                    var t = Math.Clamp((peakShare - 0.40) / 0.25, 0.0, 1.0);
                    limit = LerpInt(options.BasePermitLimit, options.HighPermitLimit, t);
                }
                else if (totals[h] > 0 && ratio >= options.LowThresholdRatio && peakShare >= 0.18)
                {
                    tier = "Normal";
                    limit = options.BasePermitLimit;
                }
                else
                {
                    tier = "Faible";
                    var lowProgress = Math.Min(
                        ratio / Math.Max(0.01, options.LowThresholdRatio),
                        peakShare / 0.18);
                    limit = LerpInt(options.MinPermitLimit, options.BasePermitLimit, Math.Clamp(lowProgress, 0.0, 1.0));
                }
            }
            else
            {
                if (IsHourInRange(h, options.DefaultPeakStartHour, options.DefaultPeakEndHour))
                {
                    var offsetFromStart = (h - options.DefaultPeakStartHour + 24) % 24;
                    if (offsetFromStart <= 2)
                    {
                        tier = "Pic";
                        limit = options.MaxPermitLimit;
                    }
                    else
                    {
                        tier = "Élevé";
                        limit = options.HighPermitLimit;
                    }
                }
                else if (IsHourInRange(h, options.DefaultLowStartHour, options.DefaultLowEndHour))
                {
                    tier = "Faible";
                    limit = options.MinPermitLimit;
                }
                else
                {
                    tier = "Normal";
                    limit = options.BasePermitLimit;
                }
            }

            limit = Math.Clamp(limit, options.MinPermitLimit, options.MaxPermitLimit);
            hours[h] = new HourlyTrafficPoint(h, $"{h:00}h", auditCounts[h], liveCounts[h], totals[h], tier, limit);

            if (tier is "Pic" or "Élevé") highHours.Add(h);
            else if (tier == "Faible") lowHours.Add(h);
        }

        var currentDecision = BuildDecision(hours[nowLocal.Hour], peakHour, peakVolume, mode, options.WindowSeconds);
        var policy = new TrafficRegulatorPolicy(
            options.WindowSeconds,
            options.MinPermitLimit,
            options.BasePermitLimit,
            options.HighPermitLimit,
            options.MaxPermitLimit,
            options.MinSamplesForAdaptive,
            options.DefaultPeakStartHour,
            options.DefaultPeakEndHour,
            options.DefaultLowStartHour,
            options.DefaultLowEndHour);

        return new TrafficSnapshot(
            DateTime.UtcNow,
            TimeZoneInfo.Local.Id,
            mode,
            options.LookbackDays,
            totalObserved,
            Math.Round(average, 2),
            peakHour,
            peakVolume,
            highHours.ToArray(),
            lowHours.ToArray(),
            currentDecision,
            hours,
            policy);
    }

    private static TrafficDecision BuildDecision(
        HourlyTrafficPoint point,
        int peakHour,
        long peakVolume,
        string mode,
        int windowSeconds)
    {
        var windowLabel = windowSeconds == 60 ? "min" : $"{windowSeconds} s";
        var reason = point.Tier switch
        {
            "Pic" => $"Pic de trafic à {point.Label} (pic maximal à {peakHour:00}h) : débit augmenté à {point.PermitLimit} req/{windowLabel}.",
            "Élevé" => $"Trafic élevé à {point.Label} : débit augmenté à {point.PermitLimit} req/{windowLabel}.",
            "Faible" => $"Trafic faible à {point.Label} : débit réduit à {point.PermitLimit} req/{windowLabel}.",
            _ => $"Trafic normal à {point.Label} : débit nominal de {point.PermitLimit} req/{windowLabel}."
        };

        return new TrafficDecision(
            point.Hour,
            point.Tier,
            point.PermitLimit,
            windowSeconds,
            peakHour,
            peakVolume,
            mode,
            reason);
    }

    private static int LerpInt(int min, int max, double t) =>
        (int)Math.Round(min + (max - min) * Math.Clamp(t, 0.0, 1.0), MidpointRounding.AwayFromZero);

    private static bool IsHourInRange(int hour, int start, int end)
    {
        if (start <= end) return hour >= start && hour <= end;
        return hour >= start || hour <= end;
    }
}

public sealed class TrafficAnalyzerHostedService(
    IServiceScopeFactory scopeFactory,
    TrafficRegulator regulator,
    ILogger<TrafficAnalyzerHostedService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await SafeRefreshAsync(stoppingToken);

        var interval = TimeSpan.FromSeconds(Math.Max(5, regulator.Options.RefreshIntervalSeconds));
        using var timer = new PeriodicTimer(interval);
        while (!stoppingToken.IsCancellationRequested && await timer.WaitForNextTickAsync(stoppingToken))
        {
            await SafeRefreshAsync(stoppingToken);
        }
    }

    private async Task SafeRefreshAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var scope = scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            await regulator.RefreshAsync(db, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Impossible d’actualiser l’analyse de trafic.");
        }
    }
}
