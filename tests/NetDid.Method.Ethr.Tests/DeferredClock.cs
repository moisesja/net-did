using AwesomeAssertions;

namespace NetDid.Method.Ethr.Tests;

/// <summary>
/// A <see cref="TimeProvider"/> for did:ethr deadline tests. Elapsed time (<see cref="Advance"/>)
/// and timer delivery (<see cref="DeliverDeadline"/>) are independent and happen only when a test
/// asks, so a deadline fires at the checkpoint the test names, never during preparation because the
/// machine was slow. A test that asserts what evidence a deadline left (an in-flight hash, a confirmed
/// receipt) must use this rather than a short wall-clock <c>WriteDeadline</c>, which races the steps
/// before that checkpoint. Use <see cref="DeliverDeadline"/> for a dependency that never completes.
/// It cancels the pending wait; <see cref="Advance"/> alone is seen only by the next elapsed check.
/// </summary>
internal sealed class DeferredClock(TimeSpan budget) : TimeProvider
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
