using Microsoft.AspNetCore.Authorization;

namespace AccessGuard.Services;

public interface ISecurityAnalytics
{
    // A denied read returns no overview.
    Task<SecurityAnalytics.Overview?> GetAsync();
}

internal sealed class SecurityAnalyticsProxy(
    ISecurityAnalytics inner,
    IAuthorizationService authorization,
    IHttpContextAccessor context) : ISecurityAnalytics
{
    public async Task<SecurityAnalytics.Overview?> GetAsync()
    {
        var user = context.HttpContext?.User;
        if (user is null || !(await authorization.AuthorizeAsync(user, "audit.read")).Succeeded)
            return null;

        return await inner.GetAsync();
    }
}
