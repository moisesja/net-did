using NetCrypto;
using NetDid.Core;
using NetDid.Core.Model;
using NetDid.Method.WebVh.Model;

namespace NetDid.Method.WebVh;

/// <summary>
/// Options for creating a new did:webvh DID.
/// </summary>
public sealed record DidWebVhCreateOptions : DidCreateOptions
{
    /// <inheritdoc />
    public override string MethodName => "webvh";

    /// <summary>The encoded fully qualified DNS name for the DID log, with an optional port such as <c>example.com%3A8443</c>.</summary>
    public required string Domain { get; init; }

    /// <summary>The optional slash-delimited deployment path. Percent-encode non-ASCII UTF-8 bytes in each segment.</summary>
    public string? Path { get; init; }

    /// <summary>The Ed25519 signer for the update key. Signs the genesis log entry (HSM-safe).</summary>
    public required ISigner UpdateKey { get; init; }

    /// <summary>Additional verification methods to include in the DID Document.</summary>
    public IReadOnlyList<VerificationMethod>? AdditionalVerificationMethods { get; init; }

    /// <summary>Services to include in the DID Document.</summary>
    public IReadOnlyList<Service>? Services { get; init; }

    /// <summary>
    /// Hashes of next update keys. A non-empty array activates pre-rotation for the next entry.
    /// </summary>
    public IReadOnlyList<string>? PreRotationCommitments { get; init; }

    /// <summary>URLs of services that have agreed to watch this DID.</summary>
    public IReadOnlyList<string>? Watchers { get; init; }

    /// <summary>Witness DIDs (must be did:key DIDs).</summary>
    public IReadOnlyList<string>? WitnessDids { get; init; }

    /// <summary>Minimum number of distinct verified witness approvals required.</summary>
    public int WitnessThreshold { get; init; } = 0;

    /// <summary>
    /// Witness proofs to include in the did-witness.json artifact. A proof whose JSON cannot be
    /// canonicalized with JCS (RFC 8785), for example one holding an unpaired UTF-16 surrogate,
    /// is rejected with <see cref="System.ArgumentException"/>: no eddsa-jcs-2022 verifier can
    /// check it.
    /// </summary>
    public IReadOnlyList<WitnessProofEntry>? WitnessProofs { get; init; }
}
