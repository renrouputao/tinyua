using TinyUa.Client.Connection;

namespace TinyUa.Client.Tests;

public class KeepAliveManagerTests
{
    [Fact]
    public void RenewalUsesNewestRevisedLifetimeAndTimeAlreadySpentInHandshake()
    {
        Assert.Equal(43000, KeepAliveManager.RenewalDelay(60000, 60000, 1000, 3000));
        Assert.Equal(14000, KeepAliveManager.RenewalDelay(20000, 60000, 46000, 47000));
        Assert.Equal(1, KeepAliveManager.RenewalDelay(20000, 60000, 46000, 66000));
    }

    [Theory]
    // Negative configured value disables the session keep-alive heartbeat.
    [InlineData(3600000, -1, 0)]
    [InlineData(3600000, -500, 0)]
    // Positive configured value is used as given, floored to 250 ms.
    [InlineData(3600000, 5000, 5000)]
    [InlineData(3600000, 100, 250)]
    // 0 = automatic: sessionTimeout / 4 clamped to [1000, 60000].
    [InlineData(3600000, 0, 60000)]   // 1 h / 4 = 15 min -> capped at 60 s
    [InlineData(8000, 0, 2000)]       // 8 s / 4 = 2 s
    [InlineData(2000, 0, 500)]        // Respect short revised session lifetimes.
    // Unknown/invalid session timeout falls back to a 60 s threshold.
    [InlineData(0, 0, 60000)]
    [InlineData(-1, 0, 60000)]
    public void ComputeSessionIdleThreshold_ResolvesExpectedThreshold(
        int sessionTimeoutMs, int configuredMs, int expected)
    {
        Assert.Equal(expected,
            KeepAliveManager.ComputeSessionIdleThreshold(sessionTimeoutMs, configuredMs));
    }
}
