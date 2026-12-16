using System.Text.Json;
using AwesomeAssertions;
using NetCid;
using NetCrypto;
using NetDid.Core.Model;
using NetDid.Core.Serialization;

namespace NetDid.Core.Tests.Serialization;

/// <summary>
/// Microsoft.IdentityModel's <c>JsonWebKey</c> reads JWK member names case-insensitively, and the
/// last one wins. RFC 7517 never makes member names case-insensitive, and it says unrecognized
/// members "MUST be ignored", so a conforming consumer treats <c>"X"</c> as an unknown member and
/// reads only <c>"x"</c>. A <c>publicKeyJwk</c> with <c>"x"</c> and <c>"X"</c> therefore named one
/// key for NetDid and another for every case-sensitive consumer: a DID controller could show
/// different keys to different verifiers. NetDid now refuses, as <see cref="JsonException"/>, a JWK
/// with two member names equal ignoring case, or with a registered JWK parameter in the wrong case.
/// RFC 7517 does not require this; it is a local hardening rule.
/// </summary>
public class JwkMemberNameCaseTests
{
    private static string B64(byte[] bytes) => Multibase.Encode(bytes, MultibaseEncoding.Base64Url, includePrefix: false);

    private static string Document(string jwkMembers) =>
        "{\"@context\":[\"https://www.w3.org/ns/did/v1\"],\"id\":\"did:example:123\"," +
        "\"verificationMethod\":[{\"id\":\"did:example:123#key-1\",\"type\":\"JsonWebKey2020\"," +
        "\"controller\":\"did:example:123\",\"publicKeyJwk\":{" + jwkMembers + "}}]}";

    public static TheoryData<string, string> CaseVariantJwks()
    {
        using var a = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        using var b = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        string x = B64(a.PublicKey), y = B64(b.PublicKey);
        return new TheoryData<string, string>
        {
            { "x and X", $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{x}\",\"X\":\"{y}\"" },
            { "crv and Crv", $"\"kty\":\"OKP\",\"crv\":\"X25519\",\"Crv\":\"Ed25519\",\"x\":\"{x}\"" },
            { "lone X", $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"X\":\"{x}\"" },
            { "lone KTY", $"\"KTY\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{x}\"" },
            { "extension foo and FOO", $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{x}\",\"foo\":1,\"FOO\":2" },
        };
    }

    [Theory]
    [MemberData(nameof(CaseVariantJwks))]
    public void Deserialize_JwkMemberNamesThatDifferOnlyInCase_ThrowsJsonException(string label, string jwkMembers)
    {
        var act = () => DidDocumentSerializer.Deserialize(Document(jwkMembers), DidContentTypes.JsonLd);

        act.Should().Throw<JsonException>(label);
    }

    [Fact]
    public void Deserialize_NormalJwkWithAnExtensionMember_StillWorks()
    {
        using var key = new DefaultKeyGenerator().Generate(KeyType.Ed25519);

        var doc = DidDocumentSerializer.Deserialize(
            Document($"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{B64(key.PublicKey)}\",\"ext\":\"value\""),
            DidContentTypes.JsonLd);

        doc.VerificationMethod!.Single().PublicKeyJwk!.X.Should().Be(B64(key.PublicKey));
    }
}
