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
    /// Public EC keys whose <c>x</c> starts with a zero byte, so trimming it is meaningful: curve, the
    /// full-width JWK <c>x</c> and <c>y</c>, and the compressed SEC1 key the resolver must return.
    /// Generated once with NetCrypto 2.0 and checked to round-trip as valid points.
    /// </summary>
    private static readonly Dictionary<KeyType, (string Crv, string X, string Y, string CompressedHex)> LeadingZeroXKeys = new()
    {
        [KeyType.P256] = ("P-256", "AH7duRfx_KYjDpQ-w7uR9p1Sduh0Mh-ALmKtM-KasPM", "mQvwZN7IGAsVMojVNyAjV2NUyNNRmzokZeuyzNplvio",
            "02007eddb917f1fca6230e943ec3bb91f69d5276e874321f802e62ad33e29ab0f3"),
        [KeyType.P384] = ("P-384", "AEJZIRwiyPtiOsgEJG-RvgGgtEBDiUyxUDex30Ok5pLmJmGqOQ81oQdBujWlOHws",
            "x2jwXUAwdh5Lf8MznLAMRJvTYnsZY6rWzIdX8zivOyaIhGg14IEUfaLXcnN1_CCe",
            "02004259211c22c8fb623ac804246f91be01a0b44043894cb15037b1df43a4e692e62661aa390f35a10741ba35a5387c2c"),
        [KeyType.P521] = ("P-521", "AAUZ3DsqgrUZwPLTPPms1ujfnpYZkyXxA7LaBdXPipxuj_ykADFWtxZa2ZBpK1iNIqf4AfzUwve8maKsAeRUSGiu",
            "AUu2LGUnvkHjfaXaI5hqo3DisScPrzfR0JaAFkW8-NIWFIpFKKEVXZmlhiFTzhyz2Fu7AoIvvYkkZNSdG4FC_gH6",
            "02000519dc3b2a82b519c0f2d33cf9acd6e8df9e96199325f103b2da05d5cf8a9c6e8ffca4003156b7165ad990692b588d22a7f801fcd4c2f7bc99a2ac01e4544868ae"),
        [KeyType.Secp256k1] = ("secp256k1", "APlxxn_xSiBe1rwlPuMtBIQ10eXYwkZzhQZy-SV7dAw", "oRLDUSqbpPAcb32hpJRV8Lx-eKRj0wQGrJcbZuaxtiA",
            "0200f971c67ff14a205ed6bc253ee32d048435d1e5d8c24673850672f9257b740c"),
    };

    /// <summary>
    /// NetCrypto 2.0 (its #83) requires each EC JWK coordinate to be exactly the curve's width
    /// (RFC 7518 §6.2.1.2–3). NetCrypto 1.x accepted an x with its leading zero byte trimmed, or a y
    /// with an extra leading zero byte, when the point was on the curve, and refused an empty x as
    /// <see cref="CryptographicException"/>. The resolver now refuses all three as
    /// <see cref="ArgumentException"/>, the #152 contract for a malformed JWK. Each case first resolves
    /// the same fixed key at full width, so the refusal is about the coordinate, not the key.
    /// </summary>
    [Theory]
    [InlineData(KeyType.P256, "trimmed")]
    [InlineData(KeyType.P256, "padded")]
    [InlineData(KeyType.P256, "empty")]
    [InlineData(KeyType.P384, "trimmed")]
    [InlineData(KeyType.P384, "padded")]
    [InlineData(KeyType.P521, "trimmed")]
    [InlineData(KeyType.P521, "padded")]
    [InlineData(KeyType.Secp256k1, "trimmed")]
    [InlineData(KeyType.Secp256k1, "padded")]
    [InlineData(KeyType.Secp256k1, "empty")]
    public async Task NetCrypto2_EcJwkCoordinateNotFullWidth_ThrowsArgumentException(KeyType keyType, string coordinate)
    {
        var (crv, x, y, compressedHex) = LeadingZeroXKeys[keyType];
        var xBytes = Base64UrlEncoder.DecodeBytes(x);
        xBytes[0].Should().Be(0x00, "the fixture's x starts with a zero byte");

        var fullWidth = await CreateJwkResolver(new JsonWebKey { Kty = "EC", Crv = crv, X = x, Y = y }).ResolveKeyAsync(DidUrl);
        var malformed = CreateJwkResolver(new JsonWebKey
        {
            Kty = "EC",
            Crv = crv,
            X = coordinate switch
            {
                "trimmed" => Base64UrlEncoder.Encode(xBytes[1..]),
                "empty" => "",
                _ => x
            },
            // 1.x already refused an x with an extra zero byte, but accepted such a y.
            Y = coordinate == "padded" ? Base64UrlEncoder.Encode([0x00, .. Base64UrlEncoder.DecodeBytes(y)]) : y
        });

        Assert.IsType<(KeyType, byte[])>(fullWidth).Item2.Should().Equal(Convert.FromHexString(compressedHex));
        await Assert.ThrowsAsync<ArgumentException>(() => malformed.ResolveKeyAsync(DidUrl));
    }

    /// <summary>
    /// Controlled Identifiers v1.0 §2.2.2: every Multikey type NetDid supports is base58-btc with
    /// the header 'z', and other headers are errors. The resolver used to decode any multibase base,
    /// so one key had several accepted publicKeyMultibase strings. Another base is now a malformed
    /// Multikey, reported as <see cref="FormatException"/> (the #152 contract).
    /// </summary>
    [Theory]
    [InlineData(MultibaseEncoding.Base64Url)]
    [InlineData(MultibaseEncoding.Base32Lower)]
    [InlineData(MultibaseEncoding.Base36Upper)]
    public async Task MultikeyInAnotherBase_ThrowsFormatException(MultibaseEncoding encoding)
    {
        using var key = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        var prefixed = Multicodec.Prefix(KeyType.Ed25519.GetMulticodec(), key.PublicKey);

        var canonical = await CreateMultikeyResolver(Multibase.Encode(prefixed, MultibaseEncoding.Base58Btc))
            .ResolveKeyAsync(DidUrl);
        var alias = () => CreateMultikeyResolver(Multibase.Encode(prefixed, encoding)).ResolveKeyAsync(DidUrl);

        Assert.IsType<(KeyType, byte[])>(canonical).Item2.Should().Equal(key.PublicKey);
        await Assert.ThrowsAnyAsync<FormatException>(alias);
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
