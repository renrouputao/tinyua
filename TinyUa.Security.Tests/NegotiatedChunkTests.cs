using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TinyUa.Client.Connection;
using TinyUa.Client.Services;
using TinyUa.Core.Binary;
using TinyUa.Core.Security;
using TinyUa.Core.Types;
using TinyUa.Transport;

namespace TinyUa.Security.Tests;

public class NegotiatedChunkTests
{
    [Fact]
    public async Task UnsupportedAckProtocolVersionStopsBeforeOpeningChannel()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(5000);
        using var client = new UaSocketClient(3000);
        await client.ConnectAsync("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, deadline.Token);
        using var peer = await listener.AcceptTcpClientAsync(deadline.Token);
        var stream = peer.GetStream();
        var hello = client.SendHelloAsync("opc.tcp://localhost", cancellationToken: deadline.Token);
        await ReadFrameAsync(stream, deadline.Token);
        using var encoder = new BinaryEncoder();
        new Header(MessageType.Acknowledge, ChunkType.Single) { BodySize = 20 }.Encode(encoder);
        new Acknowledge { ProtocolVersion = 1 }.Encode(encoder);
        await stream.WriteAsync(encoder.ToByteArray(), deadline.Token);
        Assert.Equal(0x80BE0000u, (await Assert.ThrowsAsync<UaException>(() => hello)).StatusCode);
        Assert.False(client.IsAlive);
    }

    [Fact]
    public async Task LateCancelledResponseDoesNotFaultTheNextRequest()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(5000);
        using var client = new UaSocketClient(3000);
        await client.ConnectAsync("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, deadline.Token);
        using var peer = await listener.AcceptTcpClientAsync(deadline.Token);
        var stream = peer.GetStream();
        await CompleteHelloAsync(client, stream, deadline.Token);
        using var cancel = new CancellationTokenSource();
        var first = client.SendRequestAsync(new GetEndpointsRequest(), cancellationToken: cancel.Token);
        var id1 = BinaryPrimitives.ReadUInt32LittleEndian((await ReadFrameAsync(stream, deadline.Token)).AsSpan(20));
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        var second = client.SendRequestAsync(new GetEndpointsRequest(), cancellationToken: deadline.Token);
        var id2 = BinaryPrimitives.ReadUInt32LittleEndian((await ReadFrameAsync(stream, deadline.Token)).AsSpan(20));
        var server = new SecureConnection(new NoneSecurityPolicy());
        await stream.WriteAsync(server.MessageToBinary(new byte[] { 1 }, requestId: id1), deadline.Token);
        await stream.WriteAsync(server.MessageToBinary(new byte[] { 2 }, requestId: id2), deadline.Token);
        Assert.Equal(new byte[] { 2 }, await second);
        await client.DisconnectAsync();
    }

    [Fact]
    public void SessionRequestLimitIsAppliedAlongsideAckLimit()
    {
        var channel = new SecureConnection(new NoneSecurityPolicy()) { SessionRequestLimit = 100 };
        channel.ApplyAcknowledge(new Acknowledge { MaxMessageSize = 200 });
        Assert.Equal(124, channel.MessageToBinary(new byte[100]).Length);
        Assert.Equal(0x80B80000u, Assert.Throws<UaException>(() => channel.MessageToBinary(new byte[101])).StatusCode);
    }

    [Fact]
    public void SkippingAChunkIsASequenceErrorEvenForRenew()
    {
        var sender = new SecureConnection(new NoneSecurityPolicy());
        var receiver = new SecureConnection(new NoneSecurityPolicy());
        var first = sender.MessageToBinary(new byte[] { 1 });
        receiver.ReceiveFromHeaderAndBody(Header.Decode(new BinaryDecoder(first)), first[12..]);
        _ = sender.MessageToBinary(new byte[] { 2 });
        var opn = sender.MessageToBinary(new byte[] { 3 }, MessageType.SecureOpen);
        var error = Assert.Throws<UaException>(() =>
            receiver.ReceiveFromHeaderAndBody(Header.Decode(new BinaryDecoder(opn)), opn[12..]));
        Assert.Equal(0x80880000u, error.StatusCode);
    }

    [Fact]
    public void SenderAndReceiverAgreeOnLegacySequenceRollover()
    {
        var sender = new SecureConnection(new NoneSecurityPolicy());
        var receiver = new SecureConnection(new NoneSecurityPolicy());
        const uint threshold = uint.MaxValue - 1024;
        typeof(SecureConnection).GetField("_sequenceNumber",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!.SetValue(sender, threshold - 2);
        foreach (uint sequence in new uint[] { threshold - 1, threshold, threshold + 1, 1, 2 })
        {
            var wire = sender.MessageToBinary(new ArraySegment<byte>(new byte[] { 5 }));
            Assert.Equal(sequence, BinaryPrimitives.ReadUInt32LittleEndian(wire.AsSpan(16)));
            var header = Header.Decode(new BinaryDecoder(wire));
            Assert.NotNull(receiver.ReceiveFromHeaderAndBody(header, wire[12..]));
            if (sequence == 2)
                Assert.Throws<UaException>(() => receiver.ReceiveFromHeaderAndBody(header, wire[12..]));
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NoWaitDisconnectedBeforeRegistrationThrowsWithoutCallbacks(bool waitForLock)
    {
        using var client = new UaSocketClient();
        var sendLock = (SemaphoreSlim)typeof(UaSocketClient).GetField("_sendLock",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!.GetValue(client)!;
        if (waitForLock) await sendLock.WaitAsync();
        int calls = 0;
        var pending = client.SendRequestNoWait(new GetEndpointsRequest(),
            _ => { calls++; return Task.CompletedTask; }, onError: _ => calls++, responseTimeout: TimeSpan.FromMilliseconds(20));
        if (waitForLock)
        {
            Assert.False(pending.IsCompleted);
            sendLock.Release();
        }
        await Assert.ThrowsAsync<InvalidOperationException>(() => pending.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.Equal(0, calls);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AbortCompletesOnlyMatchingRequestAndClearsPartialMessage(bool noWait)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(5000);
        using var client = new UaSocketClient(3000);
        var accept = listener.AcceptTcpClientAsync(deadline.Token);
        await client.ConnectAsync("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, deadline.Token);
        using var peer = await accept;
        var stream = peer.GetStream();
        await CompleteHelloAsync(client, stream, deadline.Token);

        var server = new SecureConnection(new NoneSecurityPolicy());
        var completion = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<byte[]> first;
        if (noWait)
        {
            await client.SendRequestNoWait(new GetEndpointsRequest(),
                bytes => { completion.SetResult(bytes); return Task.CompletedTask; }, onError: ex => completion.SetException(ex));
            first = completion.Task;
        }
        else first = client.SendRequestAsync(new GetEndpointsRequest());
        var firstRequest = await ReadFrameAsync(stream, deadline.Token);
        var firstId = BinaryPrimitives.ReadUInt32LittleEndian(firstRequest.AsSpan(20));
        var second = client.SendRequestAsync(new GetEndpointsRequest());
        var secondRequest = await ReadFrameAsync(stream, deadline.Token);
        var secondId = BinaryPrimitives.ReadUInt32LittleEndian(secondRequest.AsSpan(20));
        var part = server.MessageToBinary(new ArraySegment<byte>(new byte[] { 7 }), requestId: firstId);
        part[3] = ChunkType.Intermediate;
        using var body = new BinaryEncoder();
        new ErrorMessage { Error = new StatusCode(0x80B90000), Reason = "Response too large" }.Encode(body);
        var abort = server.MessageToBinary(body.GetBuffer(), requestId: firstId);
        abort[3] = ChunkType.Abort;
        await stream.WriteAsync(part, deadline.Token);
        await stream.WriteAsync(abort, deadline.Token);
        await stream.WriteAsync(server.MessageToBinary(new ArraySegment<byte>(new byte[] { 42 }), requestId: secondId), deadline.Token);
        var error = await Assert.ThrowsAsync<UaException>(() => first.WaitAsync(deadline.Token));
        Assert.Equal(0x80B90000u, error.StatusCode);
        Assert.Contains("Response too large", error.Message);
        Assert.Equal(new byte[] { 42 }, await second.WaitAsync(deadline.Token));
        Assert.True(client.IsAlive);
        await client.DisconnectAsync();
    }

    [Fact]
    public void NegotiatedMessageAndChunkLimitsAreEnforcedBeforeEncoding()
    {
        var connection = new SecureConnection(new NoneSecurityPolicy());
        connection.ApplyAcknowledge(new Acknowledge { ReceiveBufferSize = 8192, MaxMessageSize = 100, MaxChunkCount = 1 });
        Assert.Throws<UaException>(() => connection.MessageToBinary(new ArraySegment<byte>(new byte[101])));
        connection.ApplyAcknowledge(new Acknowledge { ReceiveBufferSize = 8192, MaxMessageSize = 0, MaxChunkCount = 1 });
        Assert.Throws<UaException>(() => connection.MessageToBinary(new ArraySegment<byte>(new byte[9000])));
        connection.ApplyAcknowledge(new Acknowledge { ReceiveBufferSize = 8192, MaxMessageSize = 0, MaxChunkCount = 0 });
        Assert.True(connection.MessageToBinary(new ArraySegment<byte>(new byte[9000])).Length > 9000);
    }

    [Fact]
    public void ConfiguredReceiveMessageLimitRejectsOversizedBody()
    {
        var sender = new SecureConnection(new NoneSecurityPolicy());
        var receiver = new SecureConnection(new NoneSecurityPolicy());
        receiver.SetReceiveLimits(100, 1);
        var wire = sender.MessageToBinary(new ArraySegment<byte>(new byte[101]));
        var decoder = new BinaryDecoder(wire);
        var header = Header.Decode(decoder);
        header.ChannelId = decoder.ReadUInt32();
        Assert.Throws<UaException>(() => receiver.ReceiveFromHeaderAndBody(header, decoder.GetRemainingBytes()));
    }

    [Theory]
    [InlineData(2147483647u)]
    [InlineData(27u)]
    [InlineData(29u)]
    public async Task InvalidAckLengthIsRejectedWithoutReadingOrAllocatingItsBody(uint length)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(3000);
        using var client = new UaSocketClient(2000);
        var accept = listener.AcceptTcpClientAsync(deadline.Token);
        await client.ConnectAsync("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, deadline.Token);
        using var peer = await accept;
        var stream = peer.GetStream();
        var hello = client.SendHelloAsync("opc.tcp://localhost", cancellationToken: deadline.Token);
        await ReadFrameAsync(stream, deadline.Token);
        var header = new byte[8];
        "ACKF"u8.CopyTo(header);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(4), length);
        await stream.WriteAsync(header, deadline.Token);
        await Assert.ThrowsAsync<UaException>(() => hello.WaitAsync(TimeSpan.FromSeconds(1)));
    }

    [Fact]
    public async Task CanConnectUsingBracketedIPv6Endpoint()
    {
        if (!Socket.OSSupportsIPv6) return;
        using var listener = new TcpListener(IPAddress.IPv6Loopback, 0);
        listener.Start();
        var url = new Uri($"opc.tcp://[::1]:{((IPEndPoint)listener.LocalEndpoint).Port}");
        using var client = new UaSocketClient(3000);
        await client.ConnectAsync(url.DnsSafeHost, url.Port);
        using var peer = await listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.True(peer.Connected);
    }

    [Theory]
    [InlineData(0u, 0u, 67108864u, 1024u)]
    [InlineData(16777216u, 5000u, 16777216u, 1024u)]
    [InlineData(uint.MaxValue, 4u, 67108864u, 4u)]
    public async Task HelloAdvertisesEffectiveReceiveLimits(uint size, uint chunks, uint expectedSize, uint expectedChunks)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(5000);
        using var client = new UaSocketClient(3000);
        await client.ConnectAsync("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, deadline.Token);
        using var peer = await listener.AcceptTcpClientAsync(deadline.Token);
        var hello = client.SendHelloAsync("opc.tcp://localhost", size, chunks, deadline.Token);
        var frame = await ReadFrameAsync(peer.GetStream(), deadline.Token);
        var advertised = Hello.Decode(new BinaryDecoder(frame, 8, frame.Length - 8));
        Assert.Equal(expectedSize, advertised.MaxMessageSize);
        Assert.Equal(expectedChunks, advertised.MaxChunkCount);
        deadline.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => hello);
    }

    [Fact]
    public async Task Hello_SmallerServerReceiveBuffer_ChunksSubsequentRequests()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(5000);
        using var client = new UaSocketClient(3000);
        var accept = listener.AcceptTcpClientAsync(deadline.Token);
        await client.ConnectAsync("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, deadline.Token);
        using var peer = await accept;
        var stream = peer.GetStream();
        var helloTask = client.SendHelloAsync("opc.tcp://localhost", cancellationToken: deadline.Token);
        await ReadFrameAsync(stream, deadline.Token);
        var encoder = new BinaryEncoder();
        new Acknowledge { ReceiveBufferSize = 8192, SendBufferSize = 65536 }.Encode(encoder);
        var ack = new byte[28];
        "ACKF"u8.CopyTo(ack);
        BinaryPrimitives.WriteInt32LittleEndian(ack.AsSpan(4), ack.Length);
        encoder.ToByteArray().CopyTo(ack, 8);
        await stream.WriteAsync(ack, deadline.Token);
        await helloTask;

        // Encode enough data to exceed the server's buffer but fit the old 64 KiB default.
        var request = new GetEndpointsRequest { EndpointUrl = new string('x', 20000) };
        await client.SendRequestNoWait(request);
        var bytes = new List<byte>();
        var chunks = 0;
        while (true)
        {
            var frame = await ReadFrameAsync(stream, deadline.Token);
            Assert.InRange(frame.Length, 24, 8192);
            bytes.AddRange(frame[24..]);
            chunks++;
            if (frame[3] == (byte)'F') break;
            Assert.Equal((byte)'C', frame[3]);
        }
        Assert.True(chunks > 1);
        var expected = new BinaryEncoder();
        request.Encode(expected);
        Assert.Equal(expected.ToByteArray(), bytes.ToArray());
    }

    [Fact]
    public void Ack_UsesPeerReceiveLimitRatherThanPeerSendLimit()
    {
        var connection = new SecureConnection(new NoneSecurityPolicy());
        var encoder = new BinaryEncoder();
        new Acknowledge { ReceiveBufferSize = 8192, SendBufferSize = 65536 }.Encode(encoder);
        connection.ReceiveFromHeaderAndBody(new Header { MessageType = MessageType.Acknowledge }, encoder.ToByteArray());
        var wire = connection.MessageToBinary(new ArraySegment<byte>(new byte[20000]));
        var offset = 0;
        while (offset < wire.Length)
        {
            var length = BinaryPrimitives.ReadInt32LittleEndian(wire.AsSpan(offset + 4));
            Assert.InRange(length, 24, 8192);
            offset += length;
        }
        Assert.Equal(wire.Length, offset);
    }

    [Fact]
    public async Task NoWaitDispatchStartsInWireOrderWithoutBlockingOnCallbacks()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(5000);
        using var client = new UaSocketClient(3000);
        var accept = listener.AcceptTcpClientAsync(deadline.Token);
        await client.ConnectAsync("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, deadline.Token);
        using var peer = await accept;
        var stream = peer.GetStream();
        await CompleteHelloAsync(client, stream, deadline.Token);

        var received = new System.Collections.Concurrent.ConcurrentQueue<int>();
        var complete = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = new SecureConnection(new NoneSecurityPolicy());
        using var responses = new MemoryStream();
        for (var index = 0; index < 32; index++)
        {
            await client.SendRequestNoWait(new GetEndpointsRequest(), body =>
            {
                received.Enqueue(BitConverter.ToInt32(body));
                if (received.Count == 32) complete.TrySetResult(true);
                return release.Task;
            });
            var request = await ReadFrameAsync(stream, deadline.Token);
            var requestId = BinaryPrimitives.ReadUInt32LittleEndian(request.AsSpan(20));
            responses.Write(server.MessageToBinary(new ArraySegment<byte>(BitConverter.GetBytes(index)), requestId: requestId));
        }
        try
        {
            await stream.WriteAsync(responses.ToArray(), deadline.Token);
            await complete.Task.WaitAsync(deadline.Token);
            Assert.Equal(Enumerable.Range(0, 32), received.ToArray());
        }
        finally { release.TrySetResult(true); }
        await client.DisconnectAsync();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LateLargeReadAfterCancellationOrTimeoutDoesNotConsumeNextReply(bool cancel)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(5000);
        var ct = deadline.Token;
        using var client = new UaSocketClient(1000);
        await client.ConnectAsync("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, ct);
        using var peer = await listener.AcceptTcpClientAsync(ct);
        var stream = peer.GetStream();
        await CompleteHelloAsync(client, stream, ct);
        using var cancelled = new CancellationTokenSource();
        using var first = new UaSocketClient.ReadCompletion();
        var pending = client.SendRequestAsync(new ReadRequest(), cancellationToken: cancelled.Token, readCompletion: first);
        uint id = BinaryPrimitives.ReadUInt32LittleEndian((await ReadFrameAsync(stream, ct)).AsSpan(20));
        if (cancel)
        {
            cancelled.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        }
        else await Assert.ThrowsAsync<TimeoutException>(() => pending);
        first.Dispose();
        using var second = new UaSocketClient.ReadCompletion();
        var next = client.SendRequestAsync(new ReadRequest(), cancellationToken: ct, readCompletion: second);
        uint nextId = BinaryPrimitives.ReadUInt32LittleEndian((await ReadFrameAsync(stream, ct)).AsSpan(20));
        var server = new SecureConnection(new NoneSecurityPolicy());
        await stream.WriteAsync(server.MessageToBinary(new byte[300000], requestId: id), ct);
        using var body = new BinaryEncoder();
        var expected = new byte[300000];
        new Random(17).NextBytes(expected);
        body.WriteByteString(expected);
        await stream.WriteAsync(server.MessageToBinary(body.GetBuffer(), requestId: nextId), ct);
        var bytes = await next.WaitAsync(ct);
        Assert.Empty(bytes);
        var value = second.Decoder(bytes).ReadByteString();
        second.Dispose();
        Assert.True(expected.AsSpan().SequenceEqual(value));
        Assert.True(client.IsAlive);
    }

    private static async Task CompleteHelloAsync(UaSocketClient client, NetworkStream stream, CancellationToken ct)
    {
        var hello = client.SendHelloAsync("opc.tcp://localhost", cancellationToken: ct);
        await ReadFrameAsync(stream, ct);
        using var ackEncoder = new BinaryEncoder();
        new Acknowledge().Encode(ackEncoder);
        var ack = new byte[28];
        "ACKF"u8.CopyTo(ack);
        BinaryPrimitives.WriteInt32LittleEndian(ack.AsSpan(4), ack.Length);
        ackEncoder.ToByteArray().CopyTo(ack, 8);
        await stream.WriteAsync(ack, ct);
        await hello;
    }

    private static async Task<byte[]> ReadFrameAsync(NetworkStream stream, CancellationToken ct)
    {
        var header = new byte[8];
        await stream.ReadExactlyAsync(header, ct);
        var frame = new byte[BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(4))];
        header.CopyTo(frame, 0);
        await stream.ReadExactlyAsync(frame.AsMemory(8), ct);
        return frame;
    }
}
