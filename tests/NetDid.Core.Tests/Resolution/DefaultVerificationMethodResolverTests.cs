using System.Security.Cryptography;
using AwesomeAssertions;
using NSubstitute;
using NetCid;
using NetCrypto;
using NetDid.Core.Model;
using NetDid.Core.Resolution;

namespace NetDid.Core.Tests.Resolution;

public class DefaultVerificationMethodResolverTests
{
    private const string Controller = "did:example:controller";
    private const string DidUrl = Controller + "#key-1";

    #region Issue #152: Multikey public-key validation

    [Theory]
    [InlineData(KeyType.Ed25519, 32)]
    [InlineData(KeyType.X25519, 32)]
    [InlineData(KeyType.P256, 33)]
    [InlineData(KeyType.P384, 49)]
    [InlineData(KeyType.P521, 67)]
    [InlineData(KeyType.Secp256k1, 33)]
    [InlineData(KeyType.Bls12381G1, 48)]
    [InlineData(KeyType.Bls12381G2, 96)]
    public async Task Issue152_WrongLength_ThrowsArgumentException(KeyType keyType, int expectedLength)
    {
        var resolver = CreateMultikeyResolver(keyType, new byte[expectedLength - 1]);

        await Assert.ThrowsAsync<ArgumentException>(() => resolver.ResolveKeyAsync(DidUrl));
    }

    [Theory]
    [InlineData(KeyType.P256, 33)]
    [InlineData(KeyType.P384, 49)]
    [InlineData(KeyType.P521, 67)]
    [InlineData(KeyType.Secp256k1, 33)]
    public async Task Issue152_InvalidSec1Point_ThrowsCryptographicException(KeyType keyType, int length)
    {
        var publicKey = new byte[length];
        Array.Fill(publicKey, byte.MaxValue);
        publicKey[0] = 0x02; // Compressed SEC1 prefix with an out-of-range X coordinate.
        var resolver = CreateMultikeyResolver(keyType, publicKey);

        await Assert.ThrowsAsync<CryptographicException>(() => resolver.ResolveKeyAsync(DidUrl));
    }

    [Fact]
    public async Task Issue152_Sec1PointOutsideCurve_ThrowsCryptographicException()
    {
        var publicKey = new byte[33];
        publicKey[0] = 0x02;
        publicKey[^1] = 0x01; // P-256 X = 1 is in range but has no corresponding Y.
        var resolver = CreateMultikeyResolver(KeyType.P256, publicKey);

        await Assert.ThrowsAsync<CryptographicException>(() => resolver.ResolveKeyAsync(DidUrl));
    }

    [Theory]
    [InlineData(KeyType.Bls12381G1, 48)]
    [InlineData(KeyType.Bls12381G2, 96)]
    public async Task Issue152_BlsIdentity_ThrowsArgumentException(KeyType keyType, int length)
    {
        var publicKey = new byte[length];
        publicKey[0] = 0xc0; // Canonical compressed encoding of the identity point.
        var resolver = CreateMultikeyResolver(keyType, publicKey);

        await Assert.ThrowsAsync<ArgumentException>(() => resolver.ResolveKeyAsync(DidUrl));
    }

    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.X25519)]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    [InlineData(KeyType.Secp256k1)]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public async Task Issue152_ValidMultikey_ReturnsOriginalKeyBytes(KeyType keyType)
    {
        using var key = new DefaultKeyGenerator().Generate(keyType);
        var resolver = CreateMultikeyResolver(keyType, key.PublicKey);

        var resolved = await resolver.ResolveKeyAsync(DidUrl);

        var (resolvedType, resolvedBytes) = Assert.IsType<(KeyType, byte[])>(resolved);
        resolvedType.Should().Be(keyType);
        resolvedBytes.Should().Equal(key.PublicKey);
    }

    #endregion

    private static DefaultVerificationMethodResolver CreateMultikeyResolver(KeyType keyType, byte[] publicKey)
    {
        var multikey = Multibase.Encode(
            Multicodec.Prefix(keyType.GetMulticodec(), publicKey), MultibaseEncoding.Base58Btc);
        var verificationMethod = new VerificationMethod
        {
            Id = DidUrl,
            Type = "Multikey",
            Controller = new Did(Controller),
            PublicKeyMultibase = multikey
        };
        var dereferencer = Substitute.For<IDidUrlDereferencer>();
        dereferencer.DereferenceAsync(DidUrl)
            .Returns(DidUrlDereferencingResult.Success(verificationMethod, DidContentTypes.JsonLd));

        return new DefaultVerificationMethodResolver(dereferencer);
    }
}
