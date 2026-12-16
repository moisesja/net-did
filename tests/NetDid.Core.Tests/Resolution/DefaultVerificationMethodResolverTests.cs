using System.Security.Cryptography;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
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

    #region Issue #152: resolved public-key validation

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

        var error = await Assert.ThrowsAsync<ArgumentException>(() => resolver.ResolveKeyAsync(DidUrl));

        error.Message.Should().Contain("invalid length");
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

    [Fact]
    public async Task Issue152_UncompressedMultikey_ThrowsForLength()
    {
        using var key = new DefaultKeyGenerator().Generate(KeyType.P256);
        var uncompressed = KeyType.P256.ToUncompressed(key.PublicKey);
        var resolver = CreateMultikeyResolver(KeyType.P256, uncompressed);

        var error = await Assert.ThrowsAsync<ArgumentException>(() => resolver.ResolveKeyAsync(DidUrl));

        error.Message.Should().Contain("invalid length");
    }

    [Theory]
    [InlineData("")]
    [InlineData("zI")]
    [InlineData("z")]
    public async Task Issue152_MalformedMultikey_ThrowsFormatException(string multikey)
    {
        var resolver = CreateMultikeyResolver(multikey);

        await Assert.ThrowsAnyAsync<FormatException>(() => resolver.ResolveKeyAsync(DidUrl));
    }

    [Theory]
    [InlineData("Ed25519", 5)]
    [InlineData("Ed25519", 31)]
    [InlineData("X25519", 0)]
    [InlineData("X25519", 64)]
    public async Task Issue152_WrongLengthJwk_ThrowsForLength(string curve, int length)
    {
        var resolver = CreateJwkResolver(new JsonWebKey
        {
            Kty = "OKP",
            Crv = curve,
            X = Multibase.Encode(new byte[length], MultibaseEncoding.Base64Url, includePrefix: false)
        });

        var error = await Assert.ThrowsAsync<ArgumentException>(() => resolver.ResolveKeyAsync(DidUrl));

        // The contract is ArgumentException (CHANGELOG 4.1.0, issue #152). Since NetCrypto 2.0,
        // JwkConverter.ExtractPublicKey rejects the length before the resolver's own check runs,
        // so the wording is NetCrypto's; both libraries' messages name the curve.
        error.Message.Should().Contain(curve);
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
    public async Task Issue152_ValidJwk_ReturnsExpectedKeyBytes(KeyType keyType)
    {
        using var key = new DefaultKeyGenerator().Generate(keyType);
        var resolver = CreateJwkResolver(JwkConverter.ToPublicJwk(key));

        var resolved = await resolver.ResolveKeyAsync(DidUrl);

        var (resolvedType, resolvedBytes) = Assert.IsType<(KeyType, byte[])>(resolved);
        resolvedType.Should().Be(keyType);
        resolvedBytes.Should().Equal(key.PublicKey);
    }

    /// <summary>
    /// NetCrypto 2.0 (its #83) requires full-width EC JWK coordinates (RFC 7518 §6.2.1.2–3). An
    /// encoder that drops a coordinate's leading zero byte wrote a JWK that 1.x accepted when the
    /// padded value was on the curve; the resolver now refuses it as <see cref="ArgumentException"/>,
    /// the #152 contract for a malformed JWK. The control resolves the same key at full width.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NetCrypto2_EcJwkWithTrimmedLeadingZeroCoordinate_ThrowsArgumentException(bool trim)
    {
        var generator = new DefaultKeyGenerator();
        KeyPair? key = null;
        JsonWebKey? jwk = null;
        for (var attempt = 0; attempt < 100_000 && jwk is null; attempt++)
        {
            var candidate = generator.Generate(KeyType.P256);
            var candidateJwk = JwkConverter.ToPublicJwk(candidate);
            if (Base64UrlEncoder.DecodeBytes(candidateJwk.X)[0] == 0x00)
                (key, jwk) = (candidate, candidateJwk);
            else
                candidate.Dispose();
        }
        jwk.Should().NotBeNull("about 1 P-256 key in 256 has an x coordinate starting with 0x00");
        using var keyScope = key;
        var x = Base64UrlEncoder.DecodeBytes(jwk!.X);
        var resolver = CreateJwkResolver(new JsonWebKey
        {
            Kty = jwk.Kty,
            Crv = jwk.Crv,
            X = Base64UrlEncoder.Encode(trim ? x[1..] : x),
            Y = jwk.Y
        });

        if (trim)
        {
            await Assert.ThrowsAsync<ArgumentException>(() => resolver.ResolveKeyAsync(DidUrl));
            return;
        }

        var (_, resolvedBytes) = Assert.IsType<(KeyType, byte[])>(await resolver.ResolveKeyAsync(DidUrl));
        resolvedBytes.Should().Equal(key!.PublicKey);
    }

    [Fact]
    public async Task Issue152_NonVerificationMethodContent_ReturnsNull()
    {
        var resolver = CreateResolver(DidUrlDereferencingResult.Success(
            "non-key content", "text/plain"));

        var resolved = await resolver.ResolveKeyAsync(DidUrl);

        resolved.Should().BeNull();
    }

    [Fact]
    public async Task Issue152_BlockchainAccountIdOnly_ReturnsNull()
    {
        var method = new VerificationMethod
        {
            Id = DidUrl,
            Type = "EcdsaSecp256k1RecoveryMethod2020",
            Controller = new Did(Controller),
            BlockchainAccountId = "eip155:1:0x0000000000000000000000000000000000000000"
        };
        var resolver = CreateResolver(DidUrlDereferencingResult.Success(method, DidContentTypes.JsonLd));

        var resolved = await resolver.ResolveKeyAsync(DidUrl);

        resolved.Should().BeNull();
    }

    #endregion

    private static DefaultVerificationMethodResolver CreateMultikeyResolver(KeyType keyType, byte[] publicKey)
    {
        var multikey = Multibase.Encode(
            Multicodec.Prefix(keyType.GetMulticodec(), publicKey), MultibaseEncoding.Base58Btc);
        return CreateMultikeyResolver(multikey);
    }

    private static DefaultVerificationMethodResolver CreateMultikeyResolver(string multikey)
    {
        var method = new VerificationMethod
        {
            Id = DidUrl,
            Type = "Multikey",
            Controller = new Did(Controller),
            PublicKeyMultibase = multikey
        };
        return CreateResolver(DidUrlDereferencingResult.Success(method, DidContentTypes.JsonLd));
    }

    private static DefaultVerificationMethodResolver CreateJwkResolver(JsonWebKey jwk)
    {
        var method = new VerificationMethod
        {
            Id = DidUrl,
            Type = "JsonWebKey2020",
            Controller = new Did(Controller),
            PublicKeyJwk = jwk
        };
        return CreateResolver(DidUrlDereferencingResult.Success(method, DidContentTypes.JsonLd));
    }

    private static DefaultVerificationMethodResolver CreateResolver(DidUrlDereferencingResult result)
    {
        var dereferencer = Substitute.For<IDidUrlDereferencer>();
        dereferencer.DereferenceAsync(DidUrl).Returns(result);
        return new DefaultVerificationMethodResolver(dereferencer);
    }
}
