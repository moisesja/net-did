using AwesomeAssertions;
using NetCrypto;
using NetDid.Core.Exceptions;
using NetDid.Method.Ethr.Crypto;
using NetDid.Method.Ethr.Emulator;
using NetDid.Method.Ethr.Erc1056;
using NetDid.Method.Ethr.Rpc;
using NetDid.Method.Ethr.Transactions;
using NSubstitute;
using Xunit;

namespace NetDid.Method.Ethr.Tests;

public class Issue160WriteDeadlineTests
{
    [Theory]
    [InlineData(false, "owner", "accountNonce")]
    [InlineData(false, "accountNonce", "gasPrice")]
    [InlineData(false, "gasPrice", "estimateGas")]
    [InlineData(false, "estimateGas", "controllerSign")]
    [InlineData(false, "controllerSign", "send")]
    [InlineData(true, "controllerSign", "send")]
    public async Task Issue160_ExpiredDirectPreparation_StopsBeforeNextDependency(
        bool deactivate, string expiresAt, string next)
    {
        var write = new WriteFixture { ExpiresAt = expiresAt };

        var error = await ExpectDeadlineAsync(() => write.RunAsync(deactivate));

        write.Checkpoints.Should().Contain(expiresAt).And.NotContain(next);
        write.Chain.CurrentBlockNumber.Should().Be(0);
        Confirmed(error).Should().BeEmpty();
        InFlight(error).Should().BeEmpty();
    }

    [Theory]
    [InlineData("metaNonce", "controllerSign")]
    [InlineData("controllerSign", "accountNonce")]
    [InlineData("relayerSign", "send")]
    public async Task Issue160_ExpiredRelayedPreparation_StopsBeforeNextDependency(string expiresAt, string next)
    {
        var write = new WriteFixture { ExpiresAt = expiresAt };

        var error = await ExpectDeadlineAsync(() => write.RunAsync(relayed: true));

        write.Checkpoints.Should().Contain(expiresAt).And.NotContain(next);
        write.Chain.CurrentBlockNumber.Should().Be(0);
        Confirmed(error).Should().BeEmpty();
        InFlight(error).Should().BeEmpty();
    }

    [Fact]
    public async Task Issue160_ExpiredSendResponse_ReportsInFlightAndSkipsReceipt()
    {
        var write = new WriteFixture { ExpiresAt = "send" };

        var error = await ExpectDeadlineAsync(() => write.RunAsync());

        write.Chain.CurrentBlockNumber.Should().Be(1);
        write.Checkpoints.Should().NotContain("receipt");
        Confirmed(error).Should().BeEmpty();
        InFlight(error).Should().BeEquivalentTo(write.SentHashes);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Issue160_ExpiredMatchingReceipt_ReportsConfirmedAndSkipsRemainingWork(bool cancelCaller)
    {
        using var cancellation = new CancellationTokenSource();
        var write = new WriteFixture
        {
            ExpiresAt = "receipt",
            AfterExpiration = cancelCaller ? cancellation.Cancel : null,
        };
        var run = () => write.RunAsync(operationCount: 2, ct: cancellation.Token);

        Exception error = cancelCaller
            ? (await run.Should().ThrowAsync<OperationCanceledException>()).Which
            : await ExpectDeadlineAsync(run);

        if (error is OperationCanceledException canceled)
        {
            canceled.CancellationToken.Should().Be(write.ReceiptCancellationToken);
            canceled.CancellationToken.IsCancellationRequested.Should().BeTrue();
        }
        write.Chain.CurrentBlockNumber.Should().Be(1);
        write.Checkpoints.Should().NotContain("changed");
        Confirmed(error).Should().Equal(write.SentHashes);
        InFlight(error).Should().BeEmpty();
    }

    [Fact]
    public async Task Issue160_ExpiredRevertReceipt_PreservesKnownFailureAndConfirmedHash()
    {
        var write = new WriteFixture { ExpiresAt = "receipt", ReceiptSucceeds = false };

        var error = (await FluentActions.Awaiting(() => write.RunAsync(operationCount: 2))
            .Should().ThrowAsync<EthereumInteractionException>()).Which;

        error.Message.Should().Contain("reverted on-chain");
        Confirmed(error).Should().Equal(write.SentHashes);
        InFlight(error).Should().BeEmpty();
        write.Checkpoints.Should().NotContain("changed");
    }

    [Fact]
    public async Task Issue160_ExpiredUnconfirmedReceipt_ReportsInFlightWithoutPollingAgain()
    {
        var write = new WriteFixture { ExpiresAt = "receipt", FirstReceiptPending = true };

        var error = await ExpectDeadlineAsync(() => write.RunAsync());

        write.Checkpoints.Count(checkpoint => checkpoint == "receipt").Should().Be(1);
        Confirmed(error).Should().BeEmpty();
        InFlight(error).Should().Equal(write.SentHashes);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Issue160_ExpiredNestedReadback_ReportsConfirmedAndDispatchesNoLogs(bool deactivate)
    {
        var write = new WriteFixture { ExpiresAt = "changed" };

        var error = await ExpectDeadlineAsync(() => write.RunAsync(deactivate));

        write.Checkpoints.Should().Contain("changed").And.NotContain("logs");
        Confirmed(error).Should().Equal(write.SentHashes);
        InFlight(error).Should().BeEmpty();
    }

    [Fact]
    public async Task Issue160_ShorterNestedReadDeadline_RetainsReadbackFailureWithConfirmedHash()
    {
        var write = new WriteFixture { ExpiresAt = "changed", UseReadClock = true };

        var error = (await FluentActions.Awaiting(() => write.RunAsync())
            .Should().ThrowAsync<EthereumInteractionException>()).Which;

        error.Message.Should().Contain("post-update resolution failed");
        write.Checkpoints.Should().Contain("changed").And.NotContain("logs");
        Confirmed(error).Should().Equal(write.SentHashes);
        InFlight(error).Should().BeEmpty();
    }

    [Fact]
    public async Task Issue160_ExpiredOwnerReadback_ReportsConfirmed()
    {
        var write = new WriteFixture { ExpiresAt = "ownerReadback" };

        var error = await ExpectDeadlineAsync(() => write.RunAsync());

        write.Checkpoints.Should().Contain("ownerReadback");
        Confirmed(error).Should().Equal(write.SentHashes);
        InFlight(error).Should().BeEmpty();
    }

    [Fact]
    public async Task Issue160_WriteTimerDelivery_AbandonsPendingReceiptAndReportsInFlight()
    {
        var write = new WriteFixture();
        var pending = new TaskCompletionSource<EthereumTransactionReceipt?>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var receiptRequested = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        write.Rpc.GetTransactionReceiptAsync(default!, default).ReturnsForAnyArgs(_ =>
        {
            receiptRequested.TrySetResult();
            return pending.Task;
        });

        var run = write.RunAsync();
        await receiptRequested.Task.WaitAsync(TimeSpan.FromSeconds(5));
        run.IsCompleted.Should().BeFalse();
        write.WriteClock.DeliverDeadline();

        var error = await ExpectDeadlineAsync(() => run.WaitAsync(TimeSpan.FromSeconds(5)));
        pending.Task.IsCompleted.Should().BeFalse();
        Confirmed(error).Should().BeEmpty();
        InFlight(error).Should().Equal(write.SentHashes);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Issue160_WriteTimerSetupConsumesBudget_NoFactoryOrBroadcast(bool deactivate)
    {
        var write = new WriteFixture();
        write.WriteClock.ElapseDuringTimerSetup = true;

        var error = await ExpectDeadlineAsync(() => write.RunAsync(deactivate));

        write.Factory.ReceivedCalls().Should().BeEmpty();
        write.Rpc.ReceivedCalls().Should().BeEmpty();
        write.Checkpoints.Should().BeEmpty();
        Confirmed(error).Should().BeEmpty();
        InFlight(error).Should().BeEmpty();
    }

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(true, true, false)]
    [InlineData(true, false, true)]
    [InlineData(true, true, true)]
    public async Task Issue160_ReceiptDependencyCancellation_UsesElapsedBudgetAndCallerPriority(
        bool elapsed, bool deliverTimer, bool cancelCaller)
    {
        const string dependencyMessage = "receipt request canceled independently";
        using var caller = new CancellationTokenSource();
        var write = new WriteFixture();
        write.Rpc.GetTransactionReceiptAsync(default!, default).ReturnsForAnyArgs(_ =>
        {
            if (deliverTimer)
                write.WriteClock.DeliverDeadline();
            else if (elapsed)
                write.WriteClock.Advance();
            if (cancelCaller)
                caller.Cancel();
            return Task.FromException<EthereumTransactionReceipt?>(
                new OperationCanceledException(dependencyMessage));
        });
        var run = () => write.RunAsync(ct: caller.Token);

        Exception error;
        if (elapsed && !cancelCaller)
        {
            error = await ExpectDeadlineAsync(run);
        }
        else
        {
            error = (await run.Should().ThrowAsync<OperationCanceledException>()).Which;
            error.Message.Should().Be(dependencyMessage);
        }

        write.SentHashes.Should().ContainSingle();
        Confirmed(error).Should().BeEmpty();
        InFlight(error).Should().Equal(write.SentHashes);
    }

    [Fact]
    public async Task Issue160_PipelineRejectsCombiningStandaloneTokenAndWriteDeadline()
    {
        var rpc = Substitute.For<IEthereumRpcClient>();
        var pair = new DefaultKeyGenerator().Generate(KeyType.Secp256k1);
        var signer = new KeyPairSigner(pair, new DefaultCryptoProvider());
        using var standalone = new CancellationTokenSource();
        using var deadline = new EthrOperationDeadline(TimeProvider.System, Timeout.InfiniteTimeSpan, default);

        var run = () => TransactionPipeline.SubmitAndConfirmAsync(
            rpc, signer, null, [], 1, new TransactionAttemptEvidence(),
            ct: standalone.Token, deadline: deadline);

        (await run.Should().ThrowExactlyAsync<ArgumentException>()).Which.ParamName.Should().Be("ct");
        rpc.ReceivedCalls().Should().BeEmpty();
    }

    [Fact]
    public async Task Issue160_WriteFactoryFailure_PreservesOriginalException()
    {
        var generator = new DefaultKeyGenerator();
        var pair = generator.Generate(KeyType.Secp256k1);
        var identity = EthereumAddress.FromCompressedPublicKey(pair.PublicKey);
        var expected = new InvalidOperationException("RPC factory unavailable");
        var factory = Substitute.For<IEthereumRpcClientFactory>();
        factory.GetOrCreate(KnownNetworks.Sepolia).Returns(_ => throw expected);
        var method = new DidEthrMethod(factory, [KnownNetworks.Sepolia], generator);

        var run = () => method.DeactivateAsync($"did:ethr:sepolia:{identity}", new DidEthrDeactivateOptions
        {
            ControllerKey = new KeyPairSigner(pair, new DefaultCryptoProvider()),
        });

        (await run.Should().ThrowExactlyAsync<InvalidOperationException>()).Which.Should().BeSameAs(expected);
    }

    private static async Task<EthereumInteractionException> ExpectDeadlineAsync(Func<Task> run)
    {
        var error = (await run.Should().ThrowAsync<EthereumInteractionException>()).Which;
        error.Message.Should().Contain("write deadline");
        return error;
    }

    private static string[] Confirmed(Exception error)
        => Assert.IsType<string[]>(error.Data[DidEthrMethod.LandedTransactionsKey]);

    private static string[] InFlight(Exception error)
        => Assert.IsType<string[]>(error.Data[DidEthrMethod.InFlightTransactionsKey]);

    private sealed class WriteFixture
    {
        private readonly DidEthrMethod _method;
        private readonly IRecoverableDigestSigner _controller;
        private readonly IRecoverableDigestSigner _relayer;
        private readonly string _did;

        public WriteFixture()
        {
            var generator = new DefaultKeyGenerator();
            var pair = generator.Generate(KeyType.Secp256k1);
            var identity = EthereumAddress.FromCompressedPublicKey(pair.PublicKey);
            _did = $"did:ethr:sepolia:{identity}";
            _controller = new ObservedSigner(new KeyPairSigner(pair, new DefaultCryptoProvider()),
                () => Observe("controllerSign"));
            _relayer = new ObservedSigner(
                new KeyPairSigner(generator.Generate(KeyType.Secp256k1), new DefaultCryptoProvider()),
                () => Observe("relayerSign"));
            var network = KnownNetworks.Sepolia;
            Chain = new EmulatedEthereumChain(network.RegistryAddress, legacyNonce: network.LegacyNonce);
            Rpc = Substitute.For<IEthereumRpcClient>();
            Rpc.CallAsync(default!, default!, default).ReturnsForAnyArgs(call =>
            {
                var to = call.ArgAt<string>(0);
                var data = call.ArgAt<string>(1);
                var checkpoint = data == Erc1056Calls.Changed(identity)
                    ? "changed"
                    : data == Erc1056Calls.IdentityOwner(identity)
                        ? Chain.CurrentBlockNumber == 0 ? "owner" : "ownerReadback"
                        : "metaNonce";
                return ObserveAsync(checkpoint, Chain.CallAsync(to, data, call.Arg<CancellationToken>()));
            });
            Rpc.GetTransactionCountAsync(default!, default).ReturnsForAnyArgs(call =>
                ObserveAsync("accountNonce", Chain.GetTransactionCountAsync(call.Arg<string>(), call.Arg<CancellationToken>())));
            Rpc.GetGasPriceAsync(default).ReturnsForAnyArgs(call =>
                ObserveAsync("gasPrice", Chain.GetGasPriceAsync(call.Arg<CancellationToken>())));
            Rpc.EstimateGasAsync(default!, default, default!, default).ReturnsForAnyArgs(call =>
                ObserveAsync("estimateGas", Chain.EstimateGasAsync(
                    call.ArgAt<string>(0), call.ArgAt<string>(1), call.ArgAt<string>(2), call.Arg<CancellationToken>())));
            Rpc.SendRawTransactionAsync(default!, default).ReturnsForAnyArgs(async call =>
            {
                var hash = await Chain.SendRawTransactionAsync(call.Arg<byte[]>(), call.Arg<CancellationToken>());
                SentHashes.Add(hash);
                Observe("send");
                return hash;
            });
            Rpc.GetTransactionReceiptAsync(default!, default).ReturnsForAnyArgs(async call =>
            {
                ReceiptCancellationToken = call.Arg<CancellationToken>();
                var receipt = await Chain.GetTransactionReceiptAsync(call.Arg<string>(), ReceiptCancellationToken);
                var returnPending = FirstReceiptPending && !Checkpoints.Contains("receipt");
                Observe("receipt");
                return returnPending || receipt is null ? null : receipt with { Succeeded = ReceiptSucceeds };
            });
            Rpc.GetLogsAsync(default!, default).ReturnsForAnyArgs(call =>
                ObserveAsync("logs", Chain.GetLogsAsync(call.Arg<EthereumLogFilter>(), call.Arg<CancellationToken>())));
            Rpc.GetBlockTimestampAsync(default, default).ReturnsForAnyArgs(call =>
                ObserveAsync("timestamp", Chain.GetBlockTimestampAsync(call.Arg<ulong>(), call.Arg<CancellationToken>())));
            Factory.GetOrCreate(network).Returns(Rpc);
            _method = new DidEthrMethod(Factory, [network], generator)
            {
                WriteDeadline = WriteClock.Budget,
                WriteTimeProvider = WriteClock,
                ResolutionDeadline = ReadClock.Budget,
                ResolutionTimeProvider = ReadClock,
            };
        }

        public EmulatedEthereumChain Chain { get; }
        public IEthereumRpcClient Rpc { get; }
        public IEthereumRpcClientFactory Factory { get; } = Substitute.For<IEthereumRpcClientFactory>();
        public DeferredClock WriteClock { get; } = new(TimeSpan.FromMinutes(1));
        private DeferredClock ReadClock { get; } = new(TimeSpan.FromSeconds(30));
        public List<string> Checkpoints { get; } = [];
        public List<string> SentHashes { get; } = [];
        public CancellationToken ReceiptCancellationToken { get; private set; }
        public string? ExpiresAt { get; init; }
        public Action? AfterExpiration { get; init; }
        public bool ReceiptSucceeds { get; init; } = true;
        public bool FirstReceiptPending { get; init; }
        public bool UseReadClock { get; init; }

        public Task RunAsync(bool deactivate = false, bool relayed = false, int operationCount = 1,
            CancellationToken ct = default)
            => deactivate
                ? _method.DeactivateAsync(_did, new DidEthrDeactivateOptions
                {
                    ControllerKey = _controller, UseMetaTransaction = relayed, Relayer = relayed ? _relayer : null,
                }, ct)
                : _method.UpdateAsync(_did, new DidEthrUpdateOptions
                {
                    ControllerKey = _controller, UseMetaTransaction = relayed, Relayer = relayed ? _relayer : null,
                    AddServices = Enumerable.Range(0, operationCount).Select(index => new DidEthrServiceAttribute
                    {
                        ServiceType = $"Service{index}", ServiceEndpoint = $"https://service{index}.example",
                    }).ToArray(),
                }, ct);

        private void Observe(string checkpoint)
        {
            Checkpoints.Add(checkpoint);
            if (checkpoint != ExpiresAt)
                return;

            (UseReadClock ? ReadClock : WriteClock).Advance();
            AfterExpiration?.Invoke();
        }

        private async Task<T> ObserveAsync<T>(string checkpoint, Task<T> response)
        {
            var value = await response;
            Observe(checkpoint);
            return value;
        }
    }

    private sealed class ObservedSigner(IRecoverableDigestSigner inner, Action afterSign)
        : IRecoverableDigestSigner
    {
        public KeyType KeyType => inner.KeyType;
        public ReadOnlyMemory<byte> PublicKey => inner.PublicKey;

        public async Task<RecoverableSignature> SignDigestAsync(
            ReadOnlyMemory<byte> digest32, CancellationToken ct = default)
        {
            var signature = await inner.SignDigestAsync(digest32, ct);
            afterSign();
            return signature;
        }
    }

    // Elapsed time and timer delivery are independent so these tests exercise
    // the completed-task case without depending on when the ThreadPool runs.
    private sealed class DeferredClock(TimeSpan budget) : TimeProvider
    {
        private long _timestamp;
        private Action? _deliverTimer;

        public TimeSpan Budget => budget;
        public bool ElapseDuringTimerSetup { get; set; }
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _timestamp;
        public void Advance() => _timestamp += budget.Ticks;

        public void DeliverDeadline()
        {
            Advance();
            _deliverTimer?.Invoke();
        }

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            dueTime.Should().Be(budget);
            period.Should().Be(Timeout.InfiniteTimeSpan);
            if (ElapseDuringTimerSetup)
                Advance();
            _deliverTimer = () => callback(state);
            return new DeferredTimer();
        }

        private sealed class DeferredTimer : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;
            public void Dispose() { }
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}
