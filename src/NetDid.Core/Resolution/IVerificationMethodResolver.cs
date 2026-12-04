using System.Security.Cryptography;
using NetCrypto;

namespace NetDid.Core.Resolution;

/// <summary>
/// Resolves a DID URL to a verification method's key type and public key bytes.
/// Used by zcap-dotnet for ZCAP verification.
/// </summary>
public interface IVerificationMethodResolver
{
    /// <summary>
    /// Resolve a DID URL to the key type and raw public key bytes of the verification method it identifies.
    /// </summary>
    /// <returns>The key type and public key bytes, or <see langword="null"/> if the DID URL cannot
    /// be dereferenced to a verification method with extractable public key material.</returns>
    /// <remarks>
    /// The default resolver checks public key length for both Multikey and JWK. Validation of
    /// Ed25519 and X25519 keys is limited to length.
    /// </remarks>
    /// <exception cref="FormatException">The default resolver could not decode the Multibase or
    /// Multicodec representation of a Multikey.</exception>
    /// <exception cref="ArgumentException">The default resolver encountered an unsupported key
    /// type, a malformed JWK, an incorrect decoded public key length, or an invalid BLS12-381
    /// public key.</exception>
    /// <exception cref="CryptographicException">The default resolver encountered an invalid SEC1
    /// public point in a Multikey of the expected length or in an EC JWK.</exception>
    /// <exception cref="TypeInitializationException">The default resolver could not initialize
    /// the native BLS validator.</exception>
    Task<(KeyType KeyType, byte[] PublicKey)?> ResolveKeyAsync(
        string didUrl,
        CancellationToken ct = default);
}
