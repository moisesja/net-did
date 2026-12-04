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

    /// <summary>
    /// A positive log-entry ordinal for methods that support ordinal selection, such as did:webvh.
    /// Supply it without <see cref="VersionId"/> or <see cref="VersionTime"/>.
    /// </summary>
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
        var ordinal = VersionNumber?.ToString(CultureInfo.InvariantCulture);
        return string.Concat(Frame(Accept), Frame(VersionId), Frame(VersionTime), Frame(ordinal), IncludeLog ? "1" : "0");
    }

    // The length identifies each field boundary even when the value contains a separator.
    private static string Frame(string? value) =>
        value is null ? "-" : string.Create(CultureInfo.InvariantCulture, $"{value.Length}:{value}");
}
