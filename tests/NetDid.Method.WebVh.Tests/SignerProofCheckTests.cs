using System.Text;
using AwesomeAssertions;
using NetCrypto;
using NetDid.Core.Exceptions;
using NetDid.Method.WebVh;

namespace NetDid.Method.WebVh.Tests;

/// <summary>
/// did:webvh verifies each proof it creates under the key the entry names before it returns a
/// log. The <see cref="ISigner"/> seam is caller-supplied: a third-party key store or HSM adapter
/// that signs with another key than it advertises (for example the 1.x alias-only store semantics,
/// which signed with whatever key held the alias) used to get a successful write whose log then
/// resolved as <c>invalidDidLog</c>.
/// </summary>
public class SignerProofCheckTests
{
    private readonly AutoAdvanceTimeProvider _clock = new(
        WebVhTimestamp.TruncateToWholeSecond(DateTimeOffset.UtcNow));

    /// <summary>Advertises one key and signs with another.</summary>
    private sealed class MismatchedSigner(ISigner advertised, ISigner actual) : ISigner
    {
        public KeyType KeyType => advertised.KeyType;
        public ReadOnlyMemory<byte> PublicKey => advertised.PublicKey;
        public string MultibasePublicKey => advertised.MultibasePublicKey;

        public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
            => actual.SignAsync(data, ct);
    }

    private static ISigner NewSigner()
        => new KeyPairSigner(new DefaultKeyGenerator().Generate(KeyType.Ed25519), new DefaultCryptoProvider());

    private DidWebVhMethod NewMethod() => new(new MockWebVhHttpClient()) { Clock = _clock };

    [Fact]
    public async Task Create_SignerSigningWithAnotherKey_ThrowsAndProducesNoLog()
    {
        var act = () => NewMethod().CreateAsync(new DidWebVhCreateOptions
        {
            Domain = "example.com",
            UpdateKey = new MismatchedSigner(NewSigner(), NewSigner())
        });

        await act.Should().ThrowAsync<CryptoVerificationException>()
            .WithMessage("*does not verify under the key it advertises*");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UpdateOrDeactivate_SignerSigningWithAnotherKey_ThrowsAndProducesNoLog(bool deactivate)
    {
        var authorized = NewSigner();
        var method = NewMethod();
        var created = await method.CreateAsync(new DidWebVhCreateOptions { Domain = "example.com", UpdateKey = authorized });
        var log = Encoding.UTF8.GetBytes((string)created.Artifacts![DidWebVhArtifacts.DidJsonl]);
        // Advertises the authorized key, so it passes the update-key authorization check.
        var lying = new MismatchedSigner(authorized, NewSigner());

        Func<Task> act = deactivate
            ? () => method.DeactivateAsync(created.Did.Value,
                new DidWebVhDeactivateOptions { CurrentLogContent = log, SigningKey = lying })
            : () => method.UpdateAsync(created.Did.Value,
                new DidWebVhUpdateOptions { CurrentLogContent = log, SigningKey = lying, NewDocument = created.DidDocument });

        await act.Should().ThrowAsync<CryptoVerificationException>()
            .WithMessage("*does not verify under the key it advertises*");
    }
}
