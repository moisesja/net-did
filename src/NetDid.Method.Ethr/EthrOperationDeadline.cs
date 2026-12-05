namespace NetDid.Method.Ethr;

/// <summary>
/// A monotonic dispatch budget plus timer-driven cancellation of pending waits.
/// A read-back can inherit the write budget while keeping its own resolution limit.
/// </summary>
internal sealed class EthrOperationDeadline : IDisposable
{
    private readonly TimeProvider _clock;
    private readonly long _started;
    private readonly CancellationTokenSource _timer;
    private readonly CancellationTokenSource _linked;
    private readonly EthrOperationDeadline? _parent;

    internal EthrOperationDeadline(
        TimeProvider clock, TimeSpan budget, CancellationToken caller, EthrOperationDeadline? parent = null)
    {
        _clock = clock;
        Budget = budget;
        _parent = parent;
        _started = clock.GetTimestamp();
        _timer = new CancellationTokenSource(budget, clock);
        _linked = CancellationTokenSource.CreateLinkedTokenSource(caller, _timer.Token);
        Token = _linked.Token;
    }

    internal TimeSpan Budget { get; }
    internal CancellationToken Token { get; }

    internal void ThrowIfExpired()
    {
        // Completed tasks may win an already-fired token. An overdue timer may also
        // still be waiting to run, so check both cancellation and monotonic time.
        Token.ThrowIfCancellationRequested();
        _parent?.ThrowIfExpired();
        if (HasElapsed)
            throw new ElapsedException(this);
    }

    private bool HasElapsed
        => Budget != Timeout.InfiniteTimeSpan && _clock.GetElapsedTime(_started) >= Budget;

    internal async Task<T> AwaitAsync<T>(Func<CancellationToken, Task<T>> dispatch)
    {
        ThrowIfExpired();
        var result = await dispatch(Token).WaitAsyncObserved(Token);
        ThrowIfExpired();
        return result;
    }

    // A dependency may cancel while the budget is already exhausted but the
    // timer callback is still pending. Classify that race by elapsed time.
    internal bool IsDeadlineCancellation(OperationCanceledException exception)
        => _timer.IsCancellationRequested
            || (exception is ElapsedException elapsed && ReferenceEquals(elapsed.Deadline, this))
            || HasElapsed;

    public void Dispose()
    {
        _linked.Dispose();
        _timer.Dispose();
    }

    private sealed class ElapsedException(EthrOperationDeadline deadline)
        : OperationCanceledException("The did:ethr operation deadline elapsed.", deadline.Token)
    {
        internal EthrOperationDeadline Deadline { get; } = deadline;
    }
}
