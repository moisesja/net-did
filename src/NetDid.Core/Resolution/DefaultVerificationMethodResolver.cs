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
    /// <exception cref="ArgumentException">A decoded Multikey has the wrong length for its key
    /// type, or its BLS12-381 public key is invalid.</exception>
    /// <exception cref="CryptographicException">A decoded SEC1 Multikey of the expected length
    /// is not a valid public point for its curve.</exception>
    /// <exception cref="TypeInitializationException">The native BLS validator could not initialize.</exception>
    public async Task<(KeyType KeyType, byte[] PublicKey)?> ResolveKeyAsync(
        string didUrl, CancellationToken ct = default)
    {
        var result = await _dereferencer.DereferenceAsync(didUrl, ct: ct);

        if (result.ContentStream is not VerificationMethod vm)
            return null;

        // Try PublicKeyMultibase first (Multikey path)
        if (vm.PublicKeyMultibase is not null)
        {
            var decoded = Multibase.Decode(vm.PublicKeyMultibase);
            var (codec, rawKey) = Multicodec.Decode(decoded);
            var keyType = KeyTypeExtensions.FromMulticodec(codec);
            if (!keyType.IsValidKeyLength(rawKey.Length))
                throw new ArgumentException($"Multikey public key has an invalid length for {keyType}.");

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
            return (keyType, publicKey);
        }

        // BlockchainAccountId only — no extractable key
        return null;
    }
}
