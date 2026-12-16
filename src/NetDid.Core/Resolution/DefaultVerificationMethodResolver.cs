using System.Security.Cryptography;
using NetCid;
using NetCrypto;
using NetDid.Core.Model;

namespace NetDid.Core.Resolution;

/// <summary>
/// Default implementation of <see cref="IVerificationMethodResolver"/>.
/// Dereferences a DID URL and extracts the key type and public key bytes.
/// </summary>
public sealed class DefaultVerificationMethodResolver : IVerificationMethodResolver
{
    private readonly IDidUrlDereferencer _dereferencer;

    public DefaultVerificationMethodResolver(IDidUrlDereferencer dereferencer)
        => _dereferencer = dereferencer;

    /// <inheritdoc/>
    /// <remarks>
    /// Multikey decoding propagates <see cref="FormatException"/> from NetCid, and a Multikey that is
    /// not base58-btc (multibase prefix <c>z</c>, Controlled Identifiers v1.0 §2.2.2) is a
    /// <see cref="FormatException"/> too. The resolver
    /// checks key length after JWK extraction from NetCrypto. Validation of Ed25519 and
    /// X25519 keys is limited to length.
    /// </remarks>
    public async Task<(KeyType KeyType, byte[] PublicKey)?> ResolveKeyAsync(
        string didUrl, CancellationToken ct = default)
    {
        var result = await _dereferencer.DereferenceAsync(didUrl, ct: ct);

        if (result.ContentStream is not VerificationMethod vm)
            return null;

        // Try PublicKeyMultibase first (Multikey path)
        if (vm.PublicKeyMultibase is not null)
        {
            // Controlled Identifiers v1.0 §2.2.2: every Multikey type NetDid supports is base58-btc
            // with the header 'z'; other headers are errors. Multibase.Decode accepts every base.
            if (!vm.PublicKeyMultibase.StartsWith('z'))
                throw new FormatException("A Multikey public key must be base58-btc (multibase prefix 'z').");
            var decoded = Multibase.Decode(vm.PublicKeyMultibase);
            var (codec, rawKey) = Multicodec.Decode(decoded);
            var keyType = KeyTypeExtensions.FromMulticodec(codec);
            RequireValidLength(keyType, rawKey, "Multikey");

            if (!keyType.IsValidEcPoint(rawKey))
            {
                var message = $"Multikey public key is not valid for {keyType}.";
                if (keyType is KeyType.Bls12381G1 or KeyType.Bls12381G2)
                    throw new ArgumentException(message);

                throw new CryptographicException(message);
            }

            return (keyType, rawKey);
        }

        // Try PublicKeyJwk (JWK path)
        if (vm.PublicKeyJwk is not null)
        {
            var (keyType, publicKey) = JwkConverter.ExtractPublicKey(vm.PublicKeyJwk);
            // NetCrypto >= 2.0 rejects wrong-length keys inside ExtractPublicKey, so this call
            // cannot fail today. It stays so the #152 contract does not rest on the dependency;
            // the shared guard is covered through the Multikey path.
            RequireValidLength(keyType, publicKey, "JWK");

            return (keyType, publicKey);
        }

        // BlockchainAccountId only — no extractable key
        return null;
    }

    /// <summary>The #152 length guard for every public-key representation the resolver reads.</summary>
    private static void RequireValidLength(KeyType keyType, byte[] publicKey, string representation)
    {
        if (!keyType.IsValidKeyLength(publicKey.Length))
            throw new ArgumentException($"{representation} public key has an invalid length for {keyType}.");
    }
}
