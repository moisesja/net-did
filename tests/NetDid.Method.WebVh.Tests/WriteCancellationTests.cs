using System.Text;
using AwesomeAssertions;
using NetCrypto;
using NetDid.Method.WebVh;

namespace NetDid.Method.WebVh.Tests;

/// <summary>
/// did:webvh writes honour a cancelled token before signing, whatever the signer does with it.
/// NetCrypto 2.0's signers started throwing <see cref="OperationCanceledException"/> for a
/// cancelled token; before, a did:webvh Create with a cancelled token completed. The method now
/// checks the token itself at the one place Create, Update and Deactivate sign, so a custom or
/// remote <see cref="ISigner"/> that ignores the token gets the same behaviour.
/// </summary>
public class WriteCancellationTests
{
    private readonly AutoAdvanceTimeProvider _clock = new(
        WebVhTimestamp.TruncateToWholeSecond(DateTimeOffset.UtcNow));

    /// <summary>Signs without looking at the token, like an HSM client with its own timeout.</summary>
    private sealed class TokenIgnoringSigner(ISigner inner) : ISigner
    {
        public int Calls { get; private set; }
        public KeyType KeyType => inner.KeyType;
        public ReadOnlyMemory<byte> PublicKey => inner.PublicKey;
        public string MultibasePublicKey => inner.MultibasePublicKey;

        public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
        {
            Calls++;
            return inner.SignAsync(data, CancellationToken.None);
        }
    }

    private static TokenIgnoringSigner NewSigner()
        => new(new KeyPairSigner(new DefaultKeyGenerator().Generate(KeyType.Ed25519), new DefaultCryptoProvider()));

    private DidWebVhMethod NewMethod() => new(new MockWebVhHttpClient()) { Clock = _clock };

    [Fact]
    public async Task Create_WithCancelledToken_ThrowsBeforeSigning()
    {
        var signer = NewSigner();

        var act = () => NewMethod().CreateAsync(
            new DidWebVhCreateOptions { Domain = "example.com", UpdateKey = signer },
            new CancellationToken(canceled: true));

        await act.Should().ThrowAsync<OperationCanceledException>();
        signer.Calls.Should().Be(0);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UpdateOrDeactivate_WithCancelledToken_ThrowsBeforeSigning(bool deactivate)
    {
        var signer = NewSigner();
        var method = NewMethod();
        var created = await method.CreateAsync(new DidWebVhCreateOptions { Domain = "example.com", UpdateKey = signer });
        var log = Encoding.UTF8.GetBytes((string)created.Artifacts![DidWebVhArtifacts.DidJsonl]);
        var callsAfterCreate = signer.Calls;
        var cancelled = new CancellationToken(canceled: true);

        Func<Task> act = deactivate
            ? () => method.DeactivateAsync(created.Did.Value,
                new DidWebVhDeactivateOptions { CurrentLogContent = log, SigningKey = signer }, cancelled)
            : () => method.UpdateAsync(created.Did.Value,
                new DidWebVhUpdateOptions { CurrentLogContent = log, SigningKey = signer, NewDocument = created.DidDocument },
                cancelled);

        await act.Should().ThrowAsync<OperationCanceledException>();
        signer.Calls.Should().Be(callsAfterCreate, "no entry may be signed for a cancelled write");
    }

    /// <summary>
    /// Cancels the token on the clock read that picks the new entry's versionTime. That read
    /// comes after log validation and after the version-time wait's own token check, so the token
    /// reaches signing already cancelled. The clock arms on the wait's start (its only
    /// <see cref="GetTimestamp"/> caller in a write), not on the earlier read for validation.
    /// </summary>
    private sealed class CancelAtVersionTimeClock(DateTimeOffset now, CancellationTokenSource cts) : TimeProvider
    {
        private bool _armed;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp()
        {
            _armed = true;
            return 0;
        }

        public override DateTimeOffset GetUtcNow()
        {
            if (_armed)
                cts.Cancel();
            return now;
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UpdateOrDeactivate_CancelledAfterValidation_ThrowsBeforeSigning(bool deactivate)
    {
        var signer = NewSigner();
        var created = await NewMethod().CreateAsync(new DidWebVhCreateOptions { Domain = "example.com", UpdateKey = signer });
        var log = Encoding.UTF8.GetBytes((string)created.Artifacts![DidWebVhArtifacts.DidJsonl]);
        var callsAfterCreate = signer.Calls;
        using var cts = new CancellationTokenSource();
        var method = new DidWebVhMethod(new MockWebVhHttpClient())
        {
            Clock = new CancelAtVersionTimeClock(_clock.GetUtcNow().AddSeconds(5), cts)
        };

        Func<Task> act = deactivate
            ? () => method.DeactivateAsync(created.Did.Value,
                new DidWebVhDeactivateOptions { CurrentLogContent = log, SigningKey = signer }, cts.Token)
            : () => method.UpdateAsync(created.Did.Value,
                new DidWebVhUpdateOptions { CurrentLogContent = log, SigningKey = signer, NewDocument = created.DidDocument },
                cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        cts.IsCancellationRequested.Should().BeTrue("the clock hook must have fired for this test to mean anything");
        signer.Calls.Should().Be(callsAfterCreate, "no entry may be signed for a cancelled write");
    }

    /// <summary>
    /// The write checks its token before proof preparation, but a token cancelled during preparation
    /// (parsing, serialization, the cryptosuite's hashing) used to reach the caller's signer anyway:
    /// the adapter the cryptosuite signs through called it unconditionally (PR #167 review). Nothing a
    /// caller supplies runs in that window, so the adapter is tested directly: at dispatch it refuses
    /// a cancelled write token, or a cancelled token from the suite, and never calls the signer.
    /// </summary>
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task SigningAdapter_TokenCancelledByDispatch_ThrowsWithoutCallingTheSigner(
        bool writeTokenCancelled, bool suiteTokenCancelled)
    {
        var signer = NewSigner();
        var adapter = new DidWebVhMethod.SnapshotSigner(
            signer, signer.MultibasePublicKey, signer.PublicKey, new CancellationToken(writeTokenCancelled));

        var act = () => adapter.SignAsync(new byte[64], new CancellationToken(suiteTokenCancelled));

        await act.Should().ThrowAsync<OperationCanceledException>();
        signer.Calls.Should().Be(0);
    }

    [Fact]
    public async Task SigningAdapter_LiveTokens_CallsTheSignerOnce()
    {
        var signer = NewSigner();
        var adapter = new DidWebVhMethod.SnapshotSigner(
            signer, signer.MultibasePublicKey, signer.PublicKey, CancellationToken.None);

        var signature = await adapter.SignAsync(new byte[64], CancellationToken.None);

        signature.Should().HaveCount(64);
        signer.Calls.Should().Be(1);
    }

    /// <summary>Ignores its token; the caller's token is cancelled while it signs.</summary>
    private sealed class CancelWhileSigningSigner(ISigner inner) : ISigner
    {
        public CancellationTokenSource? CancelOnSign { get; set; }
        public KeyType KeyType => inner.KeyType;
        public ReadOnlyMemory<byte> PublicKey => inner.PublicKey;
        public string MultibasePublicKey => inner.MultibasePublicKey;

        public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
        {
            CancelOnSign?.Cancel();
            return inner.SignAsync(data, CancellationToken.None);
        }
    }

    /// <summary>
    /// A token cancelled while a token-ignoring signer is signing used to let the write return a log
    /// anyway (round-8 review). The write checks the token once more after signing.
    /// </summary>
    [Theory]
    [InlineData("create")]
    [InlineData("update")]
    [InlineData("deactivate")]
    public async Task TokenCancelledWhileSigning_NoLogIsReturned(string operation)
    {
        using var cts = new CancellationTokenSource();
        var signer = new CancelWhileSigningSigner(
            new KeyPairSigner(new DefaultKeyGenerator().Generate(KeyType.Ed25519), new DefaultCryptoProvider()));
        var method = NewMethod();
        Func<Task> act;
        if (operation == "create")
        {
            signer.CancelOnSign = cts;
            act = () => method.CreateAsync(new DidWebVhCreateOptions { Domain = "example.com", UpdateKey = signer }, cts.Token);
        }
        else
        {
            var created = await method.CreateAsync(new DidWebVhCreateOptions { Domain = "example.com", UpdateKey = signer });
            var log = Encoding.UTF8.GetBytes((string)created.Artifacts![DidWebVhArtifacts.DidJsonl]);
            signer.CancelOnSign = cts;
            act = operation == "update"
                ? () => method.UpdateAsync(created.Did.Value,
                    new DidWebVhUpdateOptions { CurrentLogContent = log, SigningKey = signer, NewDocument = created.DidDocument }, cts.Token)
                : () => method.DeactivateAsync(created.Did.Value,
                    new DidWebVhDeactivateOptions { CurrentLogContent = log, SigningKey = signer }, cts.Token);
        }

        await act.Should().ThrowAsync<OperationCanceledException>();
        cts.IsCancellationRequested.Should().BeTrue("the signer ran and cancelled the token");
    }

    private sealed class RecordingSigner(ISigner inner) : ISigner
    {
        public List<CancellationToken> Tokens { get; } = [];
        public KeyType KeyType => inner.KeyType;
        public ReadOnlyMemory<byte> PublicKey => inner.PublicKey;
        public string MultibasePublicKey => inner.MultibasePublicKey;

        public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
        {
            Tokens.Add(ct);
            return inner.SignAsync(data, CancellationToken.None);
        }
    }

    /// <summary>
    /// Pins the wiring the adapter tests above cannot see: the write passes its own token to the
    /// signing adapter and on to the signer (round-8 review).
    /// </summary>
    [Fact]
    public async Task Create_SignerReceivesTheWritesOwnToken()
    {
        using var cts = new CancellationTokenSource();
        var signer = new RecordingSigner(
            new KeyPairSigner(new DefaultKeyGenerator().Generate(KeyType.Ed25519), new DefaultCryptoProvider()));

        await NewMethod().CreateAsync(new DidWebVhCreateOptions { Domain = "example.com", UpdateKey = signer }, cts.Token);

        signer.Tokens.Should().ContainSingle().Which.Should().Be(cts.Token);
    }

    [Fact]
    public async Task Create_WithLiveToken_TokenIgnoringSignerStillSigns()
    {
        var signer = NewSigner();

        var created = await NewMethod().CreateAsync(
            new DidWebVhCreateOptions { Domain = "example.com", UpdateKey = signer },
            new CancellationTokenSource().Token);

        created.Did.Value.Should().StartWith("did:webvh:");
        signer.Calls.Should().Be(1);
    }
}
