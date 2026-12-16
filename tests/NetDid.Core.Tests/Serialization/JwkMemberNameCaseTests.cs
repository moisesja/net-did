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
/// IdentityModel also never consumes the value of names it recognizes without modeling them
/// (<c>keys</c>, <c>priv</c>, <c>pub</c>, or names whose <c>ToUpperInvariant</c> lands on a parameter,
/// such as <c>"u\u017Fe"</c>), and reads that member's nested object as top-level members. So NetDid
/// also requires every parameter IdentityModel models to read exactly as written.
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
            // IdentityModel recognizes these names but never consumes their values, so it reads the
            // nested members as top-level JWK members (round-6 review).
            { "nested x under keys object", $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{x}\",\"keys\":{{\"x\":\"{y}\"}}" },
            { "nested x under keys array", $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{x}\",\"keys\":[{{\"x\":\"{y}\"}}]" },
            { "nested x under Pub", $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{x}\",\"Pub\":{{\"x\":\"{y}\"}}" },
            { "nested x under PRIV", $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{x}\",\"PRIV\":{{\"x\":\"{y}\"}}" },
            { "nested x under u\u017Fe (long s)", $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{x}\",\"u\u017Fe\":{{\"x\":\"{y}\"}}" },
            { "nested x under x5t#\u017F256", $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{x}\",\"x5t#\u017F256\":{{\"x\":\"{y}\"}}" },
            { "nested crv switches the key type", $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{x}\",\"keys\":{{\"crv\":\"X25519\"}}" },
        };
    }

    [Theory]
    [MemberData(nameof(CaseVariantJwks))]
    public void Deserialize_JwkMemberNamesThatDifferOnlyInCase_ThrowsJsonException(string label, string jwkMembers)
    {
        var act = () => DidDocumentSerializer.Deserialize(Document(jwkMembers), DidContentTypes.JsonLd);

        act.Should().Throw<JsonException>(label);
    }

    /// <summary>
    /// The exact lowercase <c>pub</c> and <c>priv</c> (AKP members IdentityModel reads into properties
    /// NetDid neither checks nor writes) and a JSON <c>null</c> for a modeled parameter are refused.
    /// The control is the same JWK with that member omitted, which must still parse (PR #167 review).
    /// </summary>
    [Theory]
    [InlineData("\"pub\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\"")]
    [InlineData("\"priv\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\"")]
    [InlineData("\"kid\":null")]
    [InlineData("\"x5c\":null")]
    public void Deserialize_RefusedOptionalMember_ThrowsJsonException_AndOmittingItParses(string member)
    {
        using var key = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        var required = $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{B64(key.PublicKey)}\"";

        var withMember = () => DidDocumentSerializer.Deserialize(Document($"{required},{member}"), DidContentTypes.JsonLd);
        var withoutMember = DidDocumentSerializer.Deserialize(Document(required), DidContentTypes.JsonLd);

        withMember.Should().Throw<JsonException>(member);
        withoutMember.VerificationMethod!.Single().PublicKeyJwk!.X.Should().Be(B64(key.PublicKey));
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
