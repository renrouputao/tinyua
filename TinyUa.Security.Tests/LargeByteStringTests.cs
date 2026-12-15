using System.Security.Cryptography;
using TinyUa.Client.Connection;
using TinyUa.Client.Services;
using TinyUa.Core.Binary;
using TinyUa.Core.Security;
using TinyUa.Core.Security.Certificates;
using TinyUa.Core.Types;
using TinyUa.Transport;

namespace TinyUa.Security.Tests;

public class LargeByteStringTests
{
    [Theory]
    [InlineData(0)]
    [InlineData(24)]
    public void PagedWriteMatchesNormalEncodingIncludingSuffixAndMultipleValues(int prefix)
    {
        byte[] data = RandomNumberGenerator.GetBytes(512 * 1024 + 19);
        var request = new WriteRequest
        {
            Parameters = new WriteParameters
            {
                NodesToWrite =
                [
                    new() { NodeId = new NodeId(100u), Value = new DataValue(data) { SourceTimestamp = DateTime.UtcNow } },
                    new() { NodeId = new NodeId(101u), Value = new DataValue(123) },
                    new() { NodeId = new NodeId(102u), Value = new DataValue(data) },
                    new() { NodeId = new NodeId(103u), Value = new DataValue("suffix") }
                ]
            }
        };
        using var expected = new BinaryEncoder();
        request.Encode(expected);
        using var encoder = new BinaryEncoder();
        var sender = new SecureConnection(new NoneSecurityPolicy());
        sender.ApplyAcknowledge(new Acknowledge { ReceiveBufferSize = 8192 });
        encoder.ReservePrefix(prefix);
        encoder.EnableWritePages(sender.SymmetricBodyCapacity, prefix);
        request.Encode(encoder);
        encoder.FlushWritePages();
        Array.Clear(data); // Sending must not borrow bytes from the caller.
        var pages = Assert.IsType<ChunkedWriteBuffer>(encoder.WritePages);
        Assert.True(encoder.Capacity < 65536);
        Assert.Equal(expected.Length, pages.Length);
        sender.SessionRequestLimit = (uint)expected.Length - 1;
        Assert.Throws<UaException>(() => sender.CreateWriteChunks(pages, 17));
        sender.SessionRequestLimit = (uint)expected.Length;
        var chunks = sender.CreateWriteChunks(pages, 17);
        Assert.Equal(1u, chunks[0].SequenceHeader.SequenceNumber);
        Assert.Equal(ChunkType.Single, chunks[^1].MessageHeader.ChunkType);
        Assert.True(chunks.SelectMany(c => c.Body).ToArray().AsSpan().SequenceEqual(expected.GetBuffer().AsSpan()));
        encoder.Reset();
        Assert.Null(encoder.WritePages);
        Assert.Equal(0, pages.Count);
        encoder.WriteByteString(new byte[65536]);
        Assert.Equal(65540, encoder.Length);
    }

    [Fact]
    public void SegmentedDecoderHandlesEmptyPagesAndSplitFields()
    {
        using var enc = new BinaryEncoder();
        enc.WriteUInt32(1234567);
        enc.WriteString("压测");
        enc.WriteByteString([1, 2, 3, 4]);
        enc.WriteInt64(987654321);
        enc.WriteByte(16);
        var parts = enc.GetBuffer().SelectMany(b => new[]
        {
            ArraySegment<byte>.Empty, new ArraySegment<byte>(new byte[] { 42, b, 42 }, 1, 1)
        }).ToArray();
        using var reader = new BinaryDecoder(parts);
        Assert.Equal(1234567u, reader.ReadUInt32());
        Assert.Equal("压测", reader.ReadString());
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, reader.ReadByteString());
        reader.Skip(8);
        Assert.Equal(16, reader.ReadByte());
        Assert.Empty(reader.ReadRemainingSpan().ToArray());
        Assert.Throws<InvalidOperationException>(() => reader.ReadInt32());
        reader.Reset(new byte[] { 1, 0, 0, 0 });
        Assert.Throws<InvalidOperationException>(() => reader.ReadByteString());
    }

    private static object? Feed(SecureConnection receiver, MessageChunk chunk)
    {
        using var wire = chunk.ToBufferLease();
        var d = new BinaryDecoder(wire.Array, 0, wire.Length);
        var header = Header.Decode(d);
        header.ChannelId = d.ReadUInt32();
        return receiver.ReceiveFromHeaderAndBody(header, wire.Segment.Slice(12));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ReadCompletionReleasesLeasesOnEitherSideOfCancellation(bool disposeBeforeDelivery)
    {
        var sender = new SecureConnection(new NoneSecurityPolicy());
        var receiver = new SecureConnection(new NoneSecurityPolicy());
        using var read = new UaSocketClient.ReadCompletion();
        if (disposeBeforeDelivery) read.Dispose();
        MessageChunk[]? captured = null;
        receiver.TryTakeResponseChunks = (_, parts) =>
        {
            captured = parts.ToArray();
            read.Deliver(captured);
            return true;
        };
        using var body = new BinaryEncoder();
        var bytes = RandomNumberGenerator.GetBytes(512 * 1024);
        body.WriteByteString(bytes);
        foreach (var chunk in sender.CreateMessageChunks(body.GetBuffer(), MessageType.SecureMessage, 1))
            Assert.Null(Feed(receiver, chunk));
        Assert.NotNull(captured);
        if (!disposeBeforeDelivery)
        {
            var decoder = read.Decoder(Array.Empty<byte>());
            var result = decoder.ReadByteString();
            read.Dispose();
            Assert.True(bytes.AsSpan().SequenceEqual(result));
        }
        read.Dispose();
        Assert.Equal(0, captured[0].Body.Count);
    }

    [Fact]
    public void LargeReadAllocatesOnlyTheReturnedByteArrayAndSmallMetadata()
    {
        var payload = RandomNumberGenerator.GetBytes(4 * 1024 * 1024);
        using var encoder = new BinaryEncoder();
        encoder.EnableWritePages(65512, 0);
        encoder.WriteByteString(payload);
        encoder.FlushWritePages();
        var pages = Assert.IsType<ChunkedWriteBuffer>(encoder.WritePages);
        var parts = Enumerable.Range(0, pages.Count).Select(i => pages[i]).ToArray();
        var decoder = new BinaryDecoder(parts);
        long start = GC.GetAllocatedBytesForCurrentThread();
        var value = decoder.ReadByteString();
        long allocated = GC.GetAllocatedBytesForCurrentThread() - start;
        Assert.InRange(allocated, payload.Length, payload.Length + 16384L);
        encoder.Dispose();
        Assert.True(payload.AsSpan().SequenceEqual(value));
    }

    [Theory]
    [InlineData(MessageSecurityMode.Sign)]
    [InlineData(MessageSecurityMode.SignAndEncrypt)]
    public void ProtectedChunksRoundTripAndRejectCorruption(MessageSecurityMode mode)
    {
        var pair = CertificateGenerator.CreateSelfSigned("PagedTest", "urn:tinyua:paged");
        using var key = pair.PrivateKey;
        using var cert = pair.Certificate;
        using var a = SecurityPolicyFactory.Create("Basic256Sha256", cert, cert, mode);
        using var b = SecurityPolicyFactory.Create("Basic256Sha256", cert, cert, mode);
        var sender = new SecureConnection(a);
        var receiver = new SecureConnection(b);
        var token = new ChannelSecurityToken { ChannelId = 2, TokenId = 7, RevisedLifetime = 60000, CreatedAt = DateTime.UtcNow };
        var x = RandomNumberGenerator.GetBytes(32);
        var y = RandomNumberGenerator.GetBytes(32);
        sender.SetChannel(token, SecurityTokenRequestType.Issue, x, y);
        receiver.SetChannel(token, SecurityTokenRequestType.Issue, y, x);
        using var pages = new ChunkedWriteBuffer(sender.SymmetricBodyCapacity);
        var data = RandomNumberGenerator.GetBytes(300001);
        pages.Append(data);
        object? result = null;
        foreach (var chunk in sender.CreateWriteChunks(pages, 3)) result = Feed(receiver, chunk);
        Assert.True(data.AsSpan().SequenceEqual(Assert.IsType<Message>(result).Body));
        var wire = sender.CreateWriteChunks(pages, 4)[0].ToBinary();
        wire[26] ^= 1;
        var d = new BinaryDecoder(wire);
        var header = Header.Decode(d);
        header.ChannelId = d.ReadUInt32();
        Assert.Throws<CryptographicException>(() => receiver.ReceiveFromHeaderAndBody(header, d.GetRemainingBytes()));
    }
}
