using TinyUa.Client.Services;
using TinyUa.Core.Binary;
using TinyUa.Core.Types;

namespace TinyUa.Client.Tests;

public class StandardMappingTests
{
    [Fact]
    public void FutureVariantsKeepTypeAndPayloadAndAreDecodeOnly()
    {
        for (byte id = 26; id <= 31; id++)
        {
            foreach (bool array in new[] { false, true })
            {
                using var encoded = new BinaryEncoder();
                encoded.WriteByte((byte)(id | (array ? 0x80 : 0)));
                if (array) encoded.WriteInt32(1);
                encoded.WriteByteString([1, 2]);
                encoded.WriteInt32(123);
                using var decoder = new BinaryDecoder(encoded.ToByteArray());
                var result = VariantCodec.Decode(decoder);
                Assert.Equal(id, (byte)result.VariantType);
                Assert.Equal(array, result.IsArray);
                byte[] bytes = array ? Assert.Single(Assert.IsType<byte[][]>(result.Value)) : Assert.IsType<byte[]>(result.Value);
                Assert.Equal(new byte[] { 1, 2 }, bytes);
                Assert.Equal(123, decoder.ReadInt32());
                Assert.Throws<UaException>(() => VariantCodec.Encode(encoded, result));
            }
        }
    }

    [Theory]
    [InlineData(9999)]
    [InlineData(10000)]
    [InlineData(65535)]
    public void PicosecondsAreClampedAndAbsentTimestampsIgnoreFields(int ps)
    {
        using var wire = new BinaryEncoder();
        wire.WriteByte(0x3c);
        wire.WriteDateTime(DateTime.UnixEpoch);
        wire.WriteUInt16((ushort)ps);
        wire.WriteDateTime(DateTime.UnixEpoch);
        wire.WriteUInt16((ushort)ps);
        wire.WriteByte(0x30);
        wire.WriteUInt16(123);
        wire.WriteUInt16(456);
        wire.WriteUInt32(777);
        using var decoder = new BinaryDecoder(wire.ToByteArray());
        var value = DataValue.Decode(decoder);
        Assert.Equal((ushort)9999, value.ServerPicoseconds);
        Assert.Equal((ushort)9999, value.SourcePicoseconds);
        var missing = DataValue.Decode(decoder);
        Assert.Null(missing.ServerPicoseconds);
        Assert.Null(missing.SourcePicoseconds);
        Assert.Equal(777u, decoder.ReadUInt32());
        wire.Reset();
        value.SourcePicoseconds = (ushort)ps;
        value.Encode(wire);
        var reader = new BinaryDecoder(wire.ToByteArray());
        reader.Skip(9);
        Assert.Equal((ushort)9999, reader.ReadUInt16());
    }

    [Fact]
    public void FinalUtcSecondUsesUpperSentinel()
    {
        using var wire = new BinaryEncoder();
        var end = new DateTime(9999, 12, 31, 23, 59, 59, DateTimeKind.Utc);
        wire.WriteDateTime(end.AddTicks(-1));
        wire.WriteDateTime(end);
        wire.WriteDateTime(end.AddMilliseconds(999));
        using var decoder = new BinaryDecoder(wire.ToByteArray());
        Assert.Equal(end.AddTicks(-1), decoder.ReadDateTime());
        Assert.Equal(long.MaxValue, decoder.ReadInt64());
        Assert.Equal(long.MaxValue, decoder.ReadInt64());
    }

    [Fact]
    public void ExpandedNodeIdSupportsServerTableAndLegacyInput()
    {
        var expected = NodeId.Parse("svr=4;ns=2;i=42");
        Assert.Equal("svr=4;ns=2;i=42", expected.ToString());
        Assert.Equal(expected, NodeId.Parse("ns=2;srv=4;i=42"));
        var uri = NodeId.Parse("svu=urn%3Asite%3Bline;ns=2;i=42");
        Assert.Equal("urn:site;line", uri.ServerUri);
        Assert.Equal(uri, NodeId.Parse(uri.ToString()));
        Assert.NotEqual(uri, expected);
        using var encoder = new BinaryEncoder();
        Assert.Throws<UaException>(() => NodeIdCodec.Encode(encoder, uri));
        var resolved = uri.ResolveServerUri(["local", "x", "y", "z", "urn:site;line"]);
        Assert.Equal(expected, resolved);
        ExpandedNodeIdCodec.Encode(encoder, resolved);
        Assert.Equal(expected, ExpandedNodeIdCodec.Decode(new BinaryDecoder(encoder.ToByteArray())));
    }

    [Fact]
    public void RangeWriteRequiresExactShapeButAllowsStringAndByteStringSlices()
    {
        using var encoder = new BinaryEncoder();
        void Write(string range, object value) => new WriteValue
        {
            IndexRange = range, NodeId = new NodeId(42u), Value = new DataValue(value)
        }.Encode(encoder);
        Write("0", new[] { 7 });
        Write("1:2,2", new int[,] { { 2 }, { 3 } });
        Write("1:2", "水🌍");
        Write("1:2", new byte[] { 2, 3 });
        Write("2,0:1", new[] { "xy" });
        Assert.Throws<UaException>(() => Write("0", 7));
        Assert.Throws<UaException>(() => Write("0:2", new[] { 1, 2 }));
        Assert.Throws<UaException>(() => Write("2:2", new[] { 2 }));
        Assert.Throws<UaException>(() => Write("1:2,2", new int[,] { { 2, 3 } }));
    }

    [Fact]
    public void ReservedSeverityIsBadOnly()
    {
        var reserved = new StatusCode(0xc0000000);
        Assert.True(reserved.IsBad);
        Assert.False(reserved.IsUncertain);
        Assert.False(reserved.IsGood);
    }

    [Fact]
    public void HelloChecksUtf8ByteLengthAndChannelRequestsHaveValidHandles()
    {
        using var wire = new BinaryEncoder();
        new Hello { EndpointUrl = new string('水', 1365) }.Encode(wire);
        Assert.Throws<UaException>(() => new Hello { EndpointUrl = new string('水', 1365) + "x" }.Encode(wire));
        foreach (var request in new IServiceRequest[] { new OpenSecureChannelRequest(), new CloseSecureChannelRequest() })
        {
            Assert.NotEqual(0u, request.RequestHeader.RequestHandle);
            Assert.True(request.RequestHeader.AuthenticationToken.IsNull());
        }
    }
}
