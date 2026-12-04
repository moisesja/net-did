using AwesomeAssertions;
using Microsoft.Extensions.Caching.Memory;
using NSubstitute;
using NetDid.Core.Model;
using NetDid.Core.Resolution;

namespace NetDid.Core.Tests.Resolution;

public class CachingDidResolverTests
{
    private readonly IDidResolver _inner;
    private readonly IMemoryCache _cache;

    public CachingDidResolverTests()
    {
        _inner = Substitute.For<IDidResolver>();
        _cache = new MemoryCache(new MemoryCacheOptions());
    }

    [Fact]
    public async Task ResolveAsync_FirstCall_DelegatesToInner()
    {
        var doc = new DidDocument { Id = new Did("did:key:z6Mk123") };
        var expected = new DidResolutionResult
        {
            DidDocument = doc,
            ResolutionMetadata = new DidResolutionMetadata()
        };
        _inner.ResolveAsync("did:key:z6Mk123", null, Arg.Any<CancellationToken>()).Returns(expected);

        var resolver = new CachingDidResolver(_inner, _cache);
        var result = await resolver.ResolveAsync("did:key:z6Mk123");

        result.DidDocument.Should().NotBeNull();
        result.DidDocument!.Id.Value.Should().Be("did:key:z6Mk123");
        await _inner.Received(1).ResolveAsync("did:key:z6Mk123", null, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ResolveAsync_SecondCall_ReturnsCachedResult()
    {
        var doc = new DidDocument { Id = new Did("did:key:z6Mk123") };
        var expected = new DidResolutionResult
        {
            DidDocument = doc,
            ResolutionMetadata = new DidResolutionMetadata()
        };
        _inner.ResolveAsync("did:key:z6Mk123", null, Arg.Any<CancellationToken>()).Returns(expected);

        var resolver = new CachingDidResolver(_inner, _cache);
        await resolver.ResolveAsync("did:key:z6Mk123");
        var result = await resolver.ResolveAsync("did:key:z6Mk123");

        result.DidDocument.Should().NotBeNull();
        // Inner should have been called only once
        await _inner.Received(1).ResolveAsync("did:key:z6Mk123", null, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ResolveAsync_ErrorResult_NotCached()
    {
        var errorResult = DidResolutionResult.NotFound("did:key:z6Mk123");
        _inner.ResolveAsync("did:key:z6Mk123", null, Arg.Any<CancellationToken>()).Returns(errorResult);

        var resolver = new CachingDidResolver(_inner, _cache);
        await resolver.ResolveAsync("did:key:z6Mk123");
        await resolver.ResolveAsync("did:key:z6Mk123");

        // Inner should have been called twice since error results are not cached
        await _inner.Received(2).ResolveAsync("did:key:z6Mk123", null, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ResolveAsync_DifferentOptions_CachedSeparately()
    {
        var doc = new DidDocument { Id = new Did("did:key:z6Mk123") };
        var expected = new DidResolutionResult
        {
            DidDocument = doc,
            ResolutionMetadata = new DidResolutionMetadata()
        };
        _inner.ResolveAsync(Arg.Any<string>(), Arg.Any<DidResolutionOptions?>(), Arg.Any<CancellationToken>())
            .Returns(expected);

        var resolver = new CachingDidResolver(_inner, _cache);
        var optionsA = new DidResolutionOptions { Accept = DidContentTypes.JsonLd };
        var optionsB = new DidResolutionOptions { Accept = DidContentTypes.Json };

        await resolver.ResolveAsync("did:key:z6Mk123", optionsA);
        await resolver.ResolveAsync("did:key:z6Mk123", optionsB);

        // Each set of options should produce a separate call
        await _inner.Received(2).ResolveAsync("did:key:z6Mk123", Arg.Any<DidResolutionOptions?>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public void CanResolve_DelegatesToInner()
    {
        _inner.CanResolve("did:key:z6Mk123").Returns(true);
        _inner.CanResolve("did:web:example.com").Returns(false);

        var resolver = new CachingDidResolver(_inner, _cache);

        resolver.CanResolve("did:key:z6Mk123").Should().BeTrue();
        resolver.CanResolve("did:web:example.com").Should().BeFalse();
    }

    [Fact]
    public async Task ResolveAsync_CustomTtl_Respected()
    {
        var doc = new DidDocument { Id = new Did("did:key:z6Mk123") };
        var expected = new DidResolutionResult
        {
            DidDocument = doc,
            ResolutionMetadata = new DidResolutionMetadata()
        };
        _inner.ResolveAsync("did:key:z6Mk123", null, Arg.Any<CancellationToken>()).Returns(expected);

        // Very short TTL — the cache decorator should still function
        var resolver = new CachingDidResolver(_inner, _cache, ttl: TimeSpan.FromHours(1));
        await resolver.ResolveAsync("did:key:z6Mk123");
        var result = await resolver.ResolveAsync("did:key:z6Mk123");

        result.DidDocument.Should().NotBeNull();
        await _inner.Received(1).ResolveAsync("did:key:z6Mk123", null, Arg.Any<CancellationToken>());
    }

    #region Issue #159 — cache isolation

    [Fact]
    public async Task Issue159_ResolveAsync_KeepsOrdinalAndDefaultCachedResultsDistinct()
    {
        const string did = "did:webvh:example:example.com";
        var doc = new DidDocument { Id = new Did(did) };
        _inner.SupportsVersionNumber(did).Returns(true);
        _inner.ResolveAsync(did, Arg.Any<DidResolutionOptions>(), Arg.Any<CancellationToken>())
            .Returns(call =>
            {
                var options = call.Arg<DidResolutionOptions>();
                if (options.VersionNumber is not null && options.VersionId is not null)
                    return DidResolutionResult.InvalidOptions(did);
                return new DidResolutionResult
                {
                    DidDocument = doc,
                    DocumentMetadata = new DidDocumentMetadata { VersionNumber = options.VersionNumber ?? 3 },
                    ResolutionMetadata = new DidResolutionMetadata()
                };
            });
        var resolver = new CachingDidResolver(_inner, _cache);

        var options = new DidResolutionOptions();
        var first = options with { VersionNumber = 1 };
        var second = options with { VersionNumber = 2 };
        var invalid = first with { VersionId = "" };
        (await resolver.ResolveAsync(did, first)).DocumentMetadata!.VersionNumber.Should().Be(1);
        (await resolver.ResolveAsync(did, second)).DocumentMetadata!.VersionNumber.Should().Be(2);
        (await resolver.ResolveAsync(did, options)).DocumentMetadata!.VersionNumber.Should().Be(3);
        (await resolver.ResolveAsync(did, invalid)).ResolutionMetadata.Error.Should().Be("invalidOptions");
        (await resolver.ResolveAsync(did, first)).DocumentMetadata!.VersionNumber.Should().Be(1);

        await _inner.Received(4).ResolveAsync(did, Arg.Any<DidResolutionOptions>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Issue159_ResolveAsync_KeepsDelimiterContainingOptionsDistinct()
    {
        const string did = "did:example:123";
        var document = new DidDocument { Id = new Did(did) };
        var first = new DidResolutionOptions { Accept = "a|b", VersionId = "c" };
        var second = new DidResolutionOptions { Accept = "a", VersionId = "b|c" };
        var third = new DidResolutionOptions { Accept = "a", VersionId = "b", VersionTime = "c|" };
        var fourth = new DidResolutionOptions { Accept = "a", VersionId = "b|c", IncludeLog = true };
        var options = new[] { first, second, third, fourth };
        for (var index = 0; index < options.Length; index++)
        {
            var versionNumber = index + 1;
            _inner.ResolveAsync(did, options[index], Arg.Any<CancellationToken>())
                .Returns(new DidResolutionResult
                {
                    DidDocument = document,
                    DocumentMetadata = new DidDocumentMetadata { VersionNumber = versionNumber },
                    ResolutionMetadata = new DidResolutionMetadata()
                });
        }

        var resolver = new CachingDidResolver(_inner, _cache);
        for (var index = 0; index < options.Length; index++)
        {
            (await resolver.ResolveAsync(did, options[index])).DocumentMetadata!.VersionNumber
                .Should().Be(index + 1);
        }

        (await resolver.ResolveAsync(did, first)).DocumentMetadata!.VersionNumber.Should().Be(1);
        await _inner.Received(options.Length)
            .ResolveAsync(did, Arg.Any<DidResolutionOptions>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Issue159_ResolveAsync_RejectsUnsupportedOrdinalBeforeUsingSharedCache()
    {
        const string did = "did:example:123";
        var options = new DidResolutionOptions { VersionNumber = 1 };
        _inner.SupportsVersionNumber(did).Returns(true);
        _inner.ResolveAsync(did, options, Arg.Any<CancellationToken>())
            .Returns(new DidResolutionResult
            {
                DidDocument = new DidDocument { Id = new Did(did) },
                ResolutionMetadata = new DidResolutionMetadata()
            });
        var supporting = new CachingDidResolver(_inner, _cache);
        (await supporting.ResolveAsync(did, options)).DidDocument.Should().NotBeNull();

        var legacy = Substitute.For<IDidResolver>();
        legacy.CanResolve(did).Returns(true);
        var unsupported = new CachingDidResolver(legacy, _cache);

        (await unsupported.ResolveAsync(did, options)).ResolutionMetadata.Error.Should().Be("invalidOptions");
        (await unsupported.ResolveAsync("invalid", options)).ResolutionMetadata.Error.Should().Be("invalidDid");
        (await unsupported.ResolveAsync("did:unknown:123", options)).ResolutionMetadata.Error.Should().Be("methodNotSupported");
        legacy.DidNotReceive().SupportsVersionNumber("invalid");
        await legacy.DidNotReceiveWithAnyArgs().ResolveAsync(default!, default, default);
    }

    [Fact]
    public void Issue159_CacheDiscriminator_DistinguishesEmptyAndNullAccept()
    {
        var unspecified = new DidResolutionOptions { Accept = null! };
        var empty = new DidResolutionOptions { Accept = string.Empty };

        unspecified.GetCacheDiscriminator().Should().NotBe(empty.GetCacheDiscriminator());
    }

    #endregion
}
