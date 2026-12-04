using System.Globalization;

namespace NetDid.Core.Model;

public record DidResolutionOptions
{
    /// <summary>
    /// The preferred Media Type for the DID Document representation.
    /// Supported values: "application/did+ld+json" (default), "application/did+json".
    /// </summary>
    public string Accept { get; init; } = DidContentTypes.JsonLd;

    /// <summary>W3C DID Core §7.2 query parameters — passed through by the dereferencer.</summary>
    public string? VersionId { get; init; }
    public string? VersionTime { get; init; }

    /// <summary>A positive did:webvh log-entry ordinal. Supply it without <see cref="VersionId"/>
    /// or <see cref="VersionTime"/>.</summary>
    public int? VersionNumber { get; init; }

    /// <summary>
    /// When <c>true</c>, methods that maintain a history (e.g. did:webvh) populate
    /// <see cref="DidResolutionResult.Artifacts"/> with the validated history used for the
    /// resolution. A historical query exposes history only through the selected version. Methods
    /// without history ignore this flag. Default: <c>false</c>.
    /// </summary>
    public bool IncludeLog { get; init; } = false;

    /// <summary>
    /// Returns a deterministic string for cache key discrimination.
    /// </summary>
    public string GetCacheDiscriminator()
    {
        var discriminator = $"{Accept}|{VersionId}|{VersionTime}|{IncludeLog}";
        if (VersionNumber is not { } versionNumber)
            return discriminator;

        // An empty competing selector is invalid with an ordinal, just like a nonempty one.
        var hasOtherSelector = VersionId is not null || VersionTime is not null;
        return $"{discriminator}|{hasOtherSelector}|{versionNumber.ToString(CultureInfo.InvariantCulture)}";
    }
}
