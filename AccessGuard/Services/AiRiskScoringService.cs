using AccessGuard.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;
using static AccessGuard.Services.BruteForceProtection;

namespace AccessGuard.Services;

public sealed record AiRiskFeatures(
    float HourOfDay,
    float IsWeekend,
    float FailedAttempts15m,
    float IsNewIp,
    float RolePrivilegeLevel,
    float TwoFactorEnabled);

public sealed record AiRiskPrediction(
    double RiskProbability,
    int RiskScore,
    string RiskLevel,
    bool IsSuspicious,
    string EngineMode,
    string[] Factors);

public sealed record AiModelStatus(
    string EngineMode,
    bool IsOnnxActive,
    string ModelPath,
    string? ResolvedPath,
    string? FallbackReason);

public sealed record AiInsightsSummary(
    int TotalAnalyzed,
    int SuspiciousCount,
    int CriticalCount,
    int HighCount,
    int AverageRiskScore,
    int MaxRiskScore);

public sealed record AiScoredEvent(
    long Id,
    DateTime Time,
    string Actor,
    string Action,
    string Result,
    string Ip,
    string IpDisplay,
    string? IpDetail,
    string Role,
    AiRiskFeatures Features,
    AiRiskPrediction Prediction);

public sealed record AiInsightsSnapshot(
    DateTime AnalyzedAtUtc,
    AiModelStatus Model,
    AiInsightsSummary Summary,
    AiScoredEvent[] TopRiskEvents);

public sealed class AiRiskScoringService : IDisposable
{
    public const string OnnxEngineMode = "ONNX RandomForest";
    public const string FallbackEngineMode = "Heuristic Fallback";
    public const string RelativeModelPath = "Models/AI/accessguard_model.onnx";

    private readonly InferenceSession? session;
    private readonly string inputName = "float_input";
    private readonly string? probabilityOutputName;
    private readonly string? resolvedPath;
    private readonly string? fallbackReason;

    public AiRiskScoringService(IWebHostEnvironment env, ILogger<AiRiskScoringService> logger)
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "Models", "AI", "accessguard_model.onnx"),
            Path.Combine(env.ContentRootPath, "Models", "AI", "accessguard_model.onnx")
        };

        var found = candidates.FirstOrDefault(File.Exists);
        if (found is null)
        {
            fallbackReason = $"Fichier modèle introuvable ({RelativeModelPath}). Mode heuristique actif.";
            logger.LogWarning("Modèle ONNX absent ({ModelPath}). Utilisation du mode {EngineMode}.", RelativeModelPath, FallbackEngineMode);
            return;
        }

        try
        {
            session = new InferenceSession(found);
            resolvedPath = found;
            inputName = session.InputMetadata.Keys.FirstOrDefault() ?? "float_input";
            probabilityOutputName = session.OutputMetadata
                .FirstOrDefault(kv => kv.Key.Contains("prob", StringComparison.OrdinalIgnoreCase)
                                   || kv.Value.ElementType == typeof(float))
                .Key;

            logger.LogInformation("Modèle ONNX chargé avec succès depuis {ModelPath} (entrée: {InputName}, sortie proba: {ProbOutput}).",
                found, inputName, probabilityOutputName ?? "auto");
        }
        catch (Exception ex)
        {
            session?.Dispose();
            session = null;
            resolvedPath = null;
            fallbackReason = $"Échec du chargement ONNX ({ex.Message}). Mode heuristique actif.";
            logger.LogWarning(ex, "Impossible de charger le modèle ONNX depuis {ModelPath}. Bascule sur {EngineMode}.", found, FallbackEngineMode);
        }
    }

    public string EngineMode => session is not null ? OnnxEngineMode : FallbackEngineMode;
    public bool IsOnnxActive => session is not null;

    public AiModelStatus GetStatus() => new(
        EngineMode,
        IsOnnxActive,
        RelativeModelPath,
        resolvedPath,
        fallbackReason);

    public AiRiskPrediction Predict(AiRiskFeatures raw)
    {
        var features = Normalize(raw);
        var probability = session is not null
            ? PredictWithOnnx(features)
            : PredictWithHeuristic(features);

        probability = Math.Clamp(probability, 0.0, 1.0);
        var score = (int)Math.Clamp(Math.Round(probability * 100.0, MidpointRounding.AwayFromZero), 0, 100);
        var level = probability switch
        {
            >= 0.80 => "critique",
            >= 0.55 => "elevee",
            >= 0.30 => "moyenne",
            _ => "faible"
        };

        return new AiRiskPrediction(
            Math.Round(probability, 4),
            score,
            level,
            probability >= 0.50,
            EngineMode,
            DescribeFactors(features));
    }

    public async Task<AiInsightsSnapshot> AnalyzeRecentAuditEventsAsync(
        AppDbContext db,
        int limit = 100,
        int topCount = 12,
        CancellationToken cancellationToken = default)
    {
        var recentEvents = await db.AuditEvents.AsNoTracking()
            .Where(e => e.Resource == AuthResource)
            .OrderByDescending(e => e.Id)
            .Take(limit)
            .ToListAsync(cancellationToken);

        var status = GetStatus();
        if (recentEvents.Count == 0)
        {
            return new AiInsightsSnapshot(
                DateTime.UtcNow,
                status,
                new AiInsightsSummary(0, 0, 0, 0, 0, 0),
                []);
        }

        var earliestTime = recentEvents.Min(e => e.Time);
        var failureWindowStart = earliestTime.AddMinutes(-15);

        // Fetch failure/blocked auth records covering the 15-minute sliding window for every analyzed event.
        var failureEvents = await db.AuditEvents.AsNoTracking()
            .Where(e => e.Resource == AuthResource
                && e.Time >= failureWindowStart
                && (e.Result == "Échec" || e.Result == "Bloqué"))
            .Select(e => new { e.Id, e.Time, e.Ip, e.TargetId, e.Actor })
            .ToListAsync(cancellationToken);

        // Build earliest successful login per (user key, IP) to detect whether an IP was new at event time.
        var knownIpFirstSeen = await db.AuditEvents.AsNoTracking()
            .Where(e => e.Resource == AuthResource && e.Result == "Succès" && e.Ip != "")
            .GroupBy(e => new { Key = e.TargetId != "" ? e.TargetId : e.Actor, e.Ip })
            .Select(g => new { g.Key.Key, g.Key.Ip, FirstTime = g.Min(x => x.Time) })
            .ToListAsync(cancellationToken);

        var firstSeenMap = knownIpFirstSeen.ToDictionary(
            x => (x.Key, x.Ip),
            x => x.FirstTime);

        // Load user 2FA & privilege metadata in two lightweight queries.
        var users = await db.Users.AsNoTracking()
            .Select(u => new { u.Id, u.Email, u.TwoFactorEnabled })
            .ToListAsync(cancellationToken);

        var roleAssignments = await (
            from ur in db.UserRoles.AsNoTracking()
            join r in db.Roles.AsNoTracking() on ur.RoleId equals r.Id
            select new { ur.UserId, RoleName = r.Name ?? "Employé" })
            .ToListAsync(cancellationToken);

        var rolesByUserId = roleAssignments
            .GroupBy(x => x.UserId)
            .ToDictionary(
                g => g.Key,
                g => g.OrderByDescending(x => RoleToPrivilege(x.RoleName)).First().RoleName);

        var usersById = users.ToDictionary(u => u.Id, StringComparer.Ordinal);
        var usersByEmail = users
            .Where(u => !string.IsNullOrWhiteSpace(u.Email))
            .GroupBy(u => u.Email!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var scored = new List<AiScoredEvent>(recentEvents.Count);
        foreach (var ev in recentEvents)
        {
            var user = (!string.IsNullOrEmpty(ev.TargetId) && usersById.TryGetValue(ev.TargetId, out var byId))
                ? byId
                : (!string.IsNullOrEmpty(ev.ActorId) && usersById.TryGetValue(ev.ActorId, out var byActorId))
                    ? byActorId
                    : (!string.IsNullOrEmpty(ev.Actor) && usersByEmail.TryGetValue(ev.Actor, out var byEmail))
                        ? byEmail
                        : null;

            var roleName = user is not null && rolesByUserId.TryGetValue(user.Id, out var assignedRole)
                ? assignedRole
                : "Employé";
            var privilege = RoleToPrivilege(roleName);
            var twoFactor = user?.TwoFactorEnabled == true ? 1f : 0f;

            var localTime = DateTime.SpecifyKind(ev.Time, DateTimeKind.Utc).ToLocalTime();
            var hour = localTime.Hour;
            var isWeekend = localTime.DayOfWeek is DayOfWeek.Saturday or DayOfWeek.Sunday ? 1f : 0f;

            var cutoff = ev.Time.AddMinutes(-15);
            var failed15m = failureEvents.Count(f =>
                f.Time >= cutoff && f.Time <= ev.Time && f.Id <= ev.Id &&
                ((!string.IsNullOrEmpty(ev.Ip) && f.Ip == ev.Ip)
                 || (!string.IsNullOrEmpty(ev.TargetId) && f.TargetId == ev.TargetId)));

            var userKey = !string.IsNullOrEmpty(ev.TargetId) ? ev.TargetId : ev.Actor;
            var isNewIp = 0f;
            if (!string.IsNullOrEmpty(ev.Ip))
            {
                if (firstSeenMap.TryGetValue((userKey, ev.Ip), out var firstSuccess))
                    isNewIp = firstSuccess >= ev.Time ? 1f : 0f;
                else
                    isNewIp = 1f;
            }

            var features = new AiRiskFeatures(hour, isWeekend, failed15m, isNewIp, privilege, twoFactor);
            var prediction = Predict(features);
            var formattedIp = IpAddressFormatter.Format(ev.Ip);

            scored.Add(new AiScoredEvent(
                ev.Id,
                DateTime.SpecifyKind(ev.Time, DateTimeKind.Utc),
                ev.Actor,
                ev.Action,
                ev.Result,
                ev.Ip,
                formattedIp.Primary,
                formattedIp.Detail,
                roleName,
                features,
                prediction));
        }

        var suspiciousCount = scored.Count(x => x.Prediction.IsSuspicious);
        var criticalCount = scored.Count(x => x.Prediction.RiskLevel == "critique");
        var highCount = scored.Count(x => x.Prediction.RiskLevel == "elevee");
        var avgScore = (int)Math.Round(scored.Average(x => x.Prediction.RiskScore), MidpointRounding.AwayFromZero);
        var maxScore = scored.Max(x => x.Prediction.RiskScore);

        var top = scored
            .OrderByDescending(x => x.Prediction.RiskProbability)
            .ThenByDescending(x => x.Id)
            .Take(topCount)
            .ToArray();

        return new AiInsightsSnapshot(
            DateTime.UtcNow,
            status,
            new AiInsightsSummary(scored.Count, suspiciousCount, criticalCount, highCount, avgScore, maxScore),
            top);
    }

    public static int RoleToPrivilege(string? role) => role switch
    {
        "Administrateur" => 3,
        "Auditeur" => 2,
        _ => 1
    };

    public static string PrivilegeToRole(float level) => (int)Math.Round(level) switch
    {
        3 => "Administrateur",
        2 => "Auditeur",
        _ => "Employé"
    };

    private double PredictWithOnnx(AiRiskFeatures features)
    {
        var inputData = new float[]
        {
            features.HourOfDay,
            features.IsWeekend,
            features.FailedAttempts15m,
            features.IsNewIp,
            features.RolePrivilegeLevel,
            features.TwoFactorEnabled
        };
        var tensor = new DenseTensor<float>(inputData, new[] { 1, 6 });

        var inputs = new List<NamedOnnxValue>(1)
        {
            NamedOnnxValue.CreateFromTensor(inputName, tensor)
        };

        using var results = session!.Run(inputs);
        var probResult = probabilityOutputName is not null
            ? results.FirstOrDefault(r => r.Name == probabilityOutputName)
            : results.FirstOrDefault(r => r.Value is Tensor<float>);

        if (probResult?.Value is Tensor<float> probTensor)
        {
            var flat = probTensor.ToArray();
            if (flat.Length >= 2)
                return flat[1];
            if (flat.Length == 1)
                return flat[0];
        }

        // Defensive fallback if model only emits a discrete class label.
        var labelResult = results.FirstOrDefault(r => r.Value is Tensor<long>);
        if (labelResult?.Value is Tensor<long> labelTensor)
            return labelTensor.FirstOrDefault() > 0 ? 0.85 : 0.15;

        return PredictWithHeuristic(features);
    }

    private static double PredictWithHeuristic(AiRiskFeatures f)
    {
        // Deterministic logistic risk estimator mirroring the 6 training features when the ONNX file is unavailable.
        double logit = -2.35;
        var isNight = f.HourOfDay is < 6 or >= 22;
        var isOffHours = f.HourOfDay is < 8 or >= 20;

        if (isNight) logit += 1.45;
        else if (isOffHours) logit += 0.50;

        if (f.IsWeekend >= 0.5f) logit += 0.75;
        logit += Math.Min(f.FailedAttempts15m, 12f) * 0.62;
        if (f.IsNewIp >= 0.5f) logit += 1.35;
        if (f.RolePrivilegeLevel >= 3f) logit += 0.65;
        else if (f.RolePrivilegeLevel >= 2f) logit += 0.30;
        if (f.TwoFactorEnabled < 0.5f) logit += 0.85;
        else logit -= 0.55;

        return 1.0 / (1.0 + Math.Exp(-logit));
    }

    private static AiRiskFeatures Normalize(AiRiskFeatures f) => new(
        Math.Clamp(f.HourOfDay, 0f, 23f),
        f.IsWeekend >= 0.5f ? 1f : 0f,
        Math.Clamp(f.FailedAttempts15m, 0f, 100f),
        f.IsNewIp >= 0.5f ? 1f : 0f,
        Math.Clamp((float)Math.Round(f.RolePrivilegeLevel), 1f, 3f),
        f.TwoFactorEnabled >= 0.5f ? 1f : 0f);

    private static string[] DescribeFactors(AiRiskFeatures f)
    {
        var factors = new List<string>(5);
        var hour = (int)Math.Round(f.HourOfDay);
        if (f.FailedAttempts15m >= 3f)
            factors.Add($"{(int)Math.Round(f.FailedAttempts15m)} échecs en 15 min");
        else if (f.FailedAttempts15m >= 1f)
            factors.Add($"{(int)Math.Round(f.FailedAttempts15m)} échec récent");

        if (hour is < 6 or >= 22)
            factors.Add($"Horaire nocturne ({hour:00}h)");
        if (f.IsWeekend >= 0.5f)
            factors.Add("Connexion le week-end");
        if (f.IsNewIp >= 0.5f)
            factors.Add("Nouvelle adresse IP");
        if (f.RolePrivilegeLevel >= 3f)
            factors.Add("Privilège Administrateur");
        else if (f.RolePrivilegeLevel >= 2f)
            factors.Add("Privilège Auditeur");
        if (f.TwoFactorEnabled < 0.5f)
            factors.Add("Sans 2FA");

        if (factors.Count == 0)
            factors.Add("Profil d’accès habituel");

        return factors.ToArray();
    }

    public void Dispose() => session?.Dispose();
}
