using System.Text;
using AwesomeAssertions;
using NetCid;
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

    /// <summary>
    /// An alias-bound signer whose key rotates while a signature is in flight: it advertises the
    /// old key and signs with the new one. The entry names the old key, so the write must fail.
    /// </summary>
    private sealed class RotatesDuringSigningSigner(ISigner first, ISigner next) : ISigner
    {
        private ISigner _current = first;
        public KeyType KeyType => _current.KeyType;
        public ReadOnlyMemory<byte> PublicKey => _current.PublicKey;
        public string MultibasePublicKey => _current.MultibasePublicKey;

        public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
        {
            _current = next;
            return _current.SignAsync(data, ct);
        }
    }

    /// <summary>Advertises its real key on the first read and another key on every later read.</summary>
    private sealed class ShiftingAdvertisedKeySigner(ISigner real, ISigner other) : ISigner
    {
        private int _reads;
        public KeyType KeyType => real.KeyType;
        public ReadOnlyMemory<byte> PublicKey => real.PublicKey;
        public string MultibasePublicKey => _reads++ == 0 ? real.MultibasePublicKey : other.MultibasePublicKey;
        public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default) => real.SignAsync(data, ct);
    }

    private sealed class FixedSignatureSigner(ISigner inner, byte[] signature) : ISigner
    {
        public KeyType KeyType => inner.KeyType;
        public ReadOnlyMemory<byte> PublicKey => inner.PublicKey;
        public string MultibasePublicKey => inner.MultibasePublicKey;
        public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default) => Task.FromResult(signature);
    }

    private sealed class AdvertisesSigner(ISigner inner, string multibase) : ISigner
    {
        public int Calls { get; private set; }
        public KeyType KeyType => inner.KeyType;
        public ReadOnlyMemory<byte> PublicKey => inner.PublicKey;
        public string MultibasePublicKey => multibase;

        public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
        {
            Calls++;
            return inner.SignAsync(data, ct);
        }
    }

    [Fact]
    public async Task Create_KeyRotatesWhileSigning_ThrowsAndProducesNoLog()
    {
        var act = () => NewMethod().CreateAsync(new DidWebVhCreateOptions
        {
            Domain = "example.com",
            UpdateKey = new RotatesDuringSigningSigner(NewSigner(), NewSigner())
        });

        await act.Should().ThrowAsync<CryptoVerificationException>();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UpdateOrDeactivate_KeyRotatesWhileSigning_ThrowsAndProducesNoLog(bool deactivate)
    {
        var authorized = NewSigner();
        var method = NewMethod();
        var created = await method.CreateAsync(new DidWebVhCreateOptions { Domain = "example.com", UpdateKey = authorized });
        var log = Encoding.UTF8.GetBytes((string)created.Artifacts![DidWebVhArtifacts.DidJsonl]);
        var rotating = new RotatesDuringSigningSigner(authorized, NewSigner());

        Func<Task> act = deactivate
            ? () => method.DeactivateAsync(created.Did.Value,
                new DidWebVhDeactivateOptions { CurrentLogContent = log, SigningKey = rotating })
            : () => method.UpdateAsync(created.Did.Value,
                new DidWebVhUpdateOptions { CurrentLogContent = log, SigningKey = rotating, NewDocument = created.DidDocument });

        await act.Should().ThrowAsync<CryptoVerificationException>();
    }

    /// <summary>
    /// The advertised key is read once per write. A getter that changes after its first read cannot
    /// split the entry (one key in the verification method, another in updateKeys or the check).
    /// </summary>
    [Fact]
    public async Task Create_AdvertisedKeyChangesAfterFirstRead_LogNamesOneKeyAndResolves()
    {
        var http = new MockWebVhHttpClient();
        var method = new DidWebVhMethod(http) { Clock = _clock };

        var created = await method.CreateAsync(new DidWebVhCreateOptions
        {
            Domain = "example.com",
            UpdateKey = new ShiftingAdvertisedKeySigner(NewSigner(), NewSigner())
        });
        http.SetLogResponse(DidUrlMapper.MapToLogUrl(created.Did.Value),
            Encoding.UTF8.GetBytes((string)created.Artifacts![DidWebVhArtifacts.DidJsonl]));

        (await method.ResolveAsync(created.Did.Value)).ResolutionMetadata.Error.Should().BeNull();
    }

    [Fact]
    public async Task Create_WrongLengthSignature_ThrowsCryptoVerificationException()
    {
        var act = () => NewMethod().CreateAsync(new DidWebVhCreateOptions
        {
            Domain = "example.com",
            UpdateKey = new FixedSignatureSigner(NewSigner(), new byte[63])
        });

        await act.Should().ThrowExactlyAsync<CryptoVerificationException>();
    }

    private static string Malformed(string kind, ISigner signer)
    {
        var raw = signer.PublicKey.ToArray();
        return kind switch
        {
            "base64url" => Multibase.Encode(Multicodec.Prefix(KeyType.Ed25519.GetMulticodec(), raw), MultibaseEncoding.Base64Url),
            "x25519" => Multibase.Encode(Multicodec.Prefix(KeyType.X25519.GetMulticodec(), raw), MultibaseEncoding.Base58Btc),
            "short" => Multibase.Encode(Multicodec.Prefix(KeyType.Ed25519.GetMulticodec(), raw[..31]), MultibaseEncoding.Base58Btc),
            _ => "zNotAKey0OIl",
        };
    }

    [Theory]
    [InlineData("base64url")]
    [InlineData("x25519")]
    [InlineData("short")]
    [InlineData("not-multibase")]
    public async Task Create_AdvertisedKeyNotAnEd25519Multikey_RefusedBeforeSigning(string kind)
    {
        var inner = NewSigner();
        var signer = new AdvertisesSigner(inner, Malformed(kind, inner));

        var act = () => NewMethod().CreateAsync(new DidWebVhCreateOptions { Domain = "example.com", UpdateKey = signer });

        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*not a valid Ed25519 Multikey*");
        signer.Calls.Should().Be(0, "a bad update key must fail before any signature is produced (issue #145)");
    }

    [Fact]
    public async Task Deactivate_CommittedKeyNotAnEd25519Multikey_RefusedBeforeSigning()
    {
        var current = NewSigner();
        var next = new AdvertisesSigner(NewSigner(), Malformed("x25519", NewSigner()));
        var method = NewMethod();
        var created = await method.CreateAsync(new DidWebVhCreateOptions
        {
            Domain = "example.com",
            UpdateKey = current,
            PreRotationCommitments = [PreRotationManager.ComputeKeyCommitment(next.MultibasePublicKey)]
        });
        var log = Encoding.UTF8.GetBytes((string)created.Artifacts![DidWebVhArtifacts.DidJsonl]);

        var act = () => method.DeactivateAsync(created.Did.Value,
            new DidWebVhDeactivateOptions { CurrentLogContent = log, SigningKey = next });

        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*not a valid Ed25519 Multikey*");
        next.Calls.Should().Be(0);
    }

    /// <summary>A remote signer that deserialized an empty response: no signature, or no task at all.</summary>
    private sealed class MissingOutputSigner(ISigner inner, bool nullTask) : ISigner
    {
        public KeyType KeyType => inner.KeyType;
        public ReadOnlyMemory<byte> PublicKey => inner.PublicKey;
        public string MultibasePublicKey => inner.MultibasePublicKey;
        public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
            => nullTask ? null! : Task.FromResult<byte[]>(null!);
    }

    [Theory]
    [InlineData("create", false)]
    [InlineData("create", true)]
    [InlineData("update", false)]
    [InlineData("update", true)]
    [InlineData("deactivate", false)]
    [InlineData("deactivate", true)]
    public async Task SignerReturnsNoSignature_ThrowsCryptoVerificationException(string operation, bool nullTask)
    {
        var authorized = NewSigner();
        var method = NewMethod();
        var missing = new MissingOutputSigner(authorized, nullTask);
        Func<Task> act;
        if (operation == "create")
        {
            act = () => method.CreateAsync(new DidWebVhCreateOptions { Domain = "example.com", UpdateKey = missing });
        }
        else
        {
            var created = await method.CreateAsync(new DidWebVhCreateOptions { Domain = "example.com", UpdateKey = authorized });
            var log = Encoding.UTF8.GetBytes((string)created.Artifacts![DidWebVhArtifacts.DidJsonl]);
            act = operation == "update"
                ? () => method.UpdateAsync(created.Did.Value,
                    new DidWebVhUpdateOptions { CurrentLogContent = log, SigningKey = missing, NewDocument = created.DidDocument })
                : () => method.DeactivateAsync(created.Did.Value,
                    new DidWebVhDeactivateOptions { CurrentLogContent = log, SigningKey = missing });
        }

        await act.Should().ThrowExactlyAsync<CryptoVerificationException>();
    }
}
