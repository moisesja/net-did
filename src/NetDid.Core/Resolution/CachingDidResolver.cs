using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NetDid.Core.Model;
using NetDid.Core.Parsing;

namespace NetDid.Core.Resolution;

/// <summary>
/// Caching decorator for any <see cref="IDidResolver"/>.
/// Uses <see cref="IMemoryCache"/> with configurable TTL.
/// </summary>
public sealed class CachingDidResolver : IDidResolver
{
    private readonly IDidResolver _inner;
    private readonly IMemoryCache _cache;
    private readonly TimeSpan _ttl;
    private readonly ILogger<CachingDidResolver> _logger;

    public CachingDidResolver(IDidResolver inner, IMemoryCache cache, TimeSpan? ttl = null, ILogger<CachingDidResolver>? logger = null)
    {
        _inner = inner;
        _cache = cache;
        _ttl = ttl ?? TimeSpan.FromMinutes(15);
        _logger = logger ?? NullLogger<CachingDidResolver>.Instance;
    }

    public bool CanResolve(string did) => _inner.CanResolve(did);
    public bool SupportsVersionNumber(string did) => _inner.SupportsVersionNumber(did);

    public async Task<DidResolutionResult> ResolveAsync(string did, DidResolutionOptions? options = null, CancellationToken ct = default)
    {
        if (options?.VersionNumber is not null)
        {
            if (!DidParser.IsValid(did))
                return DidResolutionResult.InvalidDid(did);
            if (!SupportsVersionNumber(did))
            {
                return CanResolve(did)
                    ? DidResolutionResult.InvalidOptions(did)
                    : DidResolutionResult.MethodNotSupported(did);
            }
        }

        var cacheKey = ComputeCacheKey(did, options);

        if (_cache.TryGetValue(cacheKey, out DidResolutionResult? cached))
        {
            _logger.LogDebug("Cache hit for {Did}", did);
            return cached!;
        }

        _logger.LogDebug("Cache miss for {Did}, resolving", did);
        var result = await _inner.ResolveAsync(did, options, ct);
        if (result.DidDocument is not null)
            _cache.Set(cacheKey, result, _ttl);

        return result;
    }

    private static (string Did, string? Options) ComputeCacheKey(string did, DidResolutionOptions? options) =>
        (did, options?.GetCacheDiscriminator());
}
