using NetDid.Core.Model;

namespace NetDid.Method.WebVh;

/// <summary>
/// Resolution options for did:webvh.
/// VersionId, VersionTime, and VersionNumber are inherited from DidResolutionOptions.
/// </summary>
public sealed record DidWebVhResolveOptions : DidResolutionOptions;
