using System.Text;
using TinyUa.Client.Connection;
using TinyUa.Client.Services;
using TinyUa.Core;
using TinyUa.Core.Binary;
using TinyUa.Core.Logging;
using TinyUa.Core.Security;
using TinyUa.Core.Types;

namespace TinyUa.Security.Tests;

[Collection("SecureServer")]
public class AuditCodecRegressionTests
{
    [Fact]
    public void XmlElementVariantsAndNullElementsInteroperateWithOpcf()
    {
        var xml = new System.Xml.XmlDocument();
        xml.LoadXml("<sample a='2'>数据</sample>");
        using var reference = new Opc.Ua.BinaryEncoder(Opc.Ua.ServiceMessageContext.GlobalContext);
        reference.WriteVariant(null, new Opc.Ua.Variant(xml.DocumentElement));
        var wire = reference.CloseAndReturnBuffer();
        var decoded = VariantCodec.Decode(new BinaryDecoder(wire));
        Assert.Equal(VariantType.XmlElement, decoded.VariantType);
        Assert.Equal(xml.OuterXml, Assert.IsType<System.Xml.XmlElement>(decoded.Value).OuterXml);
        using var encoder = new BinaryEncoder();
        VariantCodec.Encode(encoder, new Variant(xml.DocumentElement));
        Assert.Equal(wire, encoder.ToByteArray());
        encoder.Reset();
        VariantCodec.Encode(encoder, new Variant(new[] { xml.DocumentElement, null }));
        var array = Assert.IsType<System.Xml.XmlElement[]>(VariantCodec.Decode(new BinaryDecoder(encoder.ToByteArray())).Value);
        Assert.Equal(xml.OuterXml, array[0].OuterXml);
        Assert.Null(array[1]);
        using var sdk = new Opc.Ua.BinaryDecoder(encoder.ToByteArray(), Opc.Ua.ServiceMessageContext.GlobalContext);
        var referenceArray = Assert.IsType<System.Xml.XmlElement[]>(sdk.ReadVariant(null).Value);
        Assert.Equal(xml.OuterXml, referenceArray[0].OuterXml);
        Assert.Null(referenceArray[1]);
    }

    [Theory]
    [InlineData(2, -1)]
    [InlineData(-1, 1)]
    [InlineData(2, 1)]
    public void ReadResponseRespectsDiagnosticBitsAndConsumesTheEntireResponse(int locale, int text)
    {
        using var reference = new Opc.Ua.BinaryEncoder(Opc.Ua.ServiceMessageContext.GlobalContext);
        reference.WriteNodeId(null, Opc.Ua.ObjectIds.ReadResponse_Encoding_DefaultBinary);
        var response = new Opc.Ua.ReadResponse
        {
            ResponseHeader = new Opc.Ua.ResponseHeader
            {
                ServiceDiagnostics = new Opc.Ua.DiagnosticInfo { Locale = locale, LocalizedText = text },
                AdditionalHeader = new Opc.Ua.ExtensionObject(new Opc.Ua.ExpandedNodeId(12345u, 2), new byte[] { 1, 2, 3 })
            },
            Results = new Opc.Ua.DataValueCollection { new Opc.Ua.DataValue(new Opc.Ua.Variant(42)) },
            DiagnosticInfos = new Opc.Ua.DiagnosticInfoCollection { new Opc.Ua.DiagnosticInfo { AdditionalInfo = "test" } }
        };
        response.Encode(reference);
        reference.WriteUInt32(null, 12345);
        using var decoder = new BinaryDecoder(reference.CloseAndReturnBuffer());
        var header = ReadResponse.Decode(decoder).ResponseHeader;
        Assert.Equal(locale, header.ServiceDiagnostics!.Locale);
        Assert.Equal(text, header.ServiceDiagnostics.LocalizedText);
        Assert.Equal(new NodeId(12345u, 2), header.AdditionalHeader!.TypeId);
        Assert.Equal(new byte[] { 1, 2, 3 }, header.AdditionalHeader.Body);
        Assert.Equal(12345u, decoder.ReadUInt32());
        Assert.False(decoder.HasMore);
    }

    [Theory]
    [InlineData("i=1234")]
    [InlineData("i=123456")]
    [InlineData("s=counter")]
    [InlineData("b=AQID")]
    [InlineData("g=12345678-1234-1234-1234-123456789abc")]
    public void ExpandedNodeIdWithUriZerosOnlyWireIndex(string identifier)
    {
        var original = NodeId.Parse($"ns=3;nsu=urn%3Aplant;{identifier}");
        using var encoder = new BinaryEncoder();
        NodeIdCodec.Encode(encoder, original);
        using var decoder = new BinaryDecoder(encoder.ToByteArray());
        var expanded = ExpandedNodeIdCodec.Decode(decoder);
        Assert.Equal(0, expanded.NamespaceIndex);
        Assert.Equal("urn:plant", expanded.NamespaceUri);
        Assert.Equal(3, original.NamespaceIndex);
        Assert.False(decoder.HasMore);
    }

    [Fact]
    public void ParallelWritesOfSharedDataValueAreByteIdentical()
    {
        var now = DateTime.UtcNow;
        var value = new DataValue(new Variant(42), StatusCode.Bad)
        {
            SourceTimestamp = now, SourcePicoseconds = 123,
            ServerTimestamp = now.AddSeconds(1), ServerPicoseconds = 456
        };
        var nodes = new[] { new WriteValue { NodeId = new NodeId(2258u), Value = value } };
        WriteRequest Request() => new()
        {
            RequestHeader = new RequestHeader { Timestamp = now },
            Parameters = new WriteParameters { NodesToWrite = nodes }
        };
        using var serial = new BinaryEncoder();
        Request().Encode(serial);
        var expected = serial.ToByteArray();
        Parallel.For(0, 8, _ =>
        {
            var request = Request();
            using var encoder = new BinaryEncoder();
            for (int i = 0; i < 50_000; i++)
            {
                encoder.Reset();
                request.Encode(encoder);
                Assert.True(encoder.GetBuffer().AsSpan().SequenceEqual(expected));
            }
        });
    }

    [Fact]
    public void OpaqueNodeIdOwnsItsIdentifier()
    {
        byte[] source = { 1, 2, 3 };
        var key = new NodeId(source, 2);
        var lookup = new Dictionary<NodeId, int> { [key] = 42 };
        source[0] = 0;
        Assert.IsType<byte[]>(key.Identifier)[1] = 0;
        var original = new NodeId(new byte[] { 1, 2, 3 }, 2);
        Assert.Equal(42, lookup[original]);
        using var encoder = new BinaryEncoder();
        NodeIdCodec.Encode(encoder, key);
        Assert.Equal(original, NodeIdCodec.Decode(new BinaryDecoder(encoder.ToByteArray())));
    }

    [Fact]
    public void DateTimeBoundariesMatchOpcf()
    {
        var epoch = DateTime.FromFileTimeUtc(0);
        foreach (var time in new[] { DateTime.MinValue, epoch.AddYears(-101), epoch, epoch.AddTicks(1),
                     DateTime.SpecifyKind(new DateTime(2026, 12, 14, 12, 30, 45), DateTimeKind.Unspecified),
                     DateTime.UnixEpoch, DateTime.SpecifyKind(DateTime.MaxValue.AddSeconds(-1), DateTimeKind.Utc), DateTime.MaxValue })
        {
            using var reference = new Opc.Ua.BinaryEncoder(Opc.Ua.ServiceMessageContext.GlobalContext);
            reference.WriteDateTime(null, time);
            using var encoder = new BinaryEncoder();
            encoder.WriteDateTime(time);
            Assert.Equal(reference.CloseAndReturnBuffer(), encoder.ToByteArray());
            var expectedTime = time == DateTime.MaxValue ? DateTime.MaxValue
                : time.Kind == DateTimeKind.Utc ? time : time.ToUniversalTime();
            Assert.Equal(expectedTime <= epoch ? DateTime.MinValue : expectedTime,
                new BinaryDecoder(encoder.ToByteArray()).ReadDateTime());
        }
        Assert.Equal(DateTime.MinValue, new BinaryDecoder(BitConverter.GetBytes(-1L)).ReadDateTime());
        Assert.Equal(DateTime.MaxValue, new BinaryDecoder(BitConverter.GetBytes(long.MaxValue - 1)).ReadDateTime());
    }

    [Fact]
    public void XmlExtensionAndNextFieldRoundTripWithOpcf()
    {
        var xml = new System.Xml.XmlDocument();
        xml.LoadXml("<data>数据</data>");
        using var reference = new Opc.Ua.BinaryEncoder(Opc.Ua.ServiceMessageContext.GlobalContext);
        reference.WriteExtensionObject(null, new Opc.Ua.ExtensionObject(new Opc.Ua.ExpandedNodeId(12345u, 2), xml.DocumentElement));
        reference.WriteInt32(null, 12345);
        var decoder = new BinaryDecoder(reference.CloseAndReturnBuffer());
        var extension = ExtensionObject.Decode(decoder);
        Assert.Equal(2, extension.Encoding);
        Assert.Equal(xml.OuterXml, Encoding.UTF8.GetString(extension.Body!));
        Assert.Equal(12345, decoder.ReadInt32());
        Assert.False(decoder.HasMore);
        using var encoder = new BinaryEncoder();
        extension.Encode(encoder);
        encoder.WriteInt32(12345);
        using var reader = new Opc.Ua.BinaryDecoder(encoder.ToByteArray(), Opc.Ua.ServiceMessageContext.GlobalContext);
        Assert.Equal(xml.OuterXml, Assert.IsType<System.Xml.XmlElement>(reader.ReadExtensionObject(null).Body).OuterXml);
        Assert.Equal(12345, reader.ReadInt32(null));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void NullExtensionBodyPreservesNextField(byte encoding)
    {
        using var encoder = new BinaryEncoder();
        new ExtensionObject { Encoding = encoding }.Encode(encoder);
        encoder.WriteInt32(12345);
        var decoder = new BinaryDecoder(encoder.ToByteArray());
        Assert.Null(ExtensionObject.Decode(decoder).Body);
        Assert.Equal(12345, decoder.ReadInt32());
        Assert.Throws<UaException>(() => new ExtensionObject { Encoding = 3 }.Encode(encoder));
        Assert.Throws<UaException>(() => ExtensionObject.Decode(new BinaryDecoder(new byte[] { 0, 0, 3 })));
    }

    [Fact]
    public void VariantArrayInteroperatesWithOpcf()
    {
        var array = new Variant?[] { new(123), new("abc"), null, new(new[] { 1, 2 }) };
        using var encoder = new BinaryEncoder();
        VariantCodec.Encode(encoder, new Variant(array));
        using var reader = new Opc.Ua.BinaryDecoder(encoder.ToByteArray(), Opc.Ua.ServiceMessageContext.GlobalContext);
        var reference = reader.ReadVariant(null);
        var elements = Assert.IsType<Opc.Ua.Variant[]>(reference.Value);
        Assert.Equal(123, elements[0].Value);
        Assert.Equal("abc", elements[1].Value);
        Assert.Null(elements[2].Value);
        Assert.Equal(new[] { 1, 2 }, Assert.IsType<int[]>(elements[3].Value));
        using var writer = new Opc.Ua.BinaryEncoder(Opc.Ua.ServiceMessageContext.GlobalContext);
        writer.WriteVariant(null, reference);
        var decoded = VariantCodec.Decode(new BinaryDecoder(writer.CloseAndReturnBuffer()));
        var values = Assert.IsType<Variant[]>(decoded.Value);
        Assert.Equal(123, values[0].Value);
        Assert.Equal("abc", values[1].Value);
        Assert.Equal(VariantType.Null, values[2].VariantType);
        Assert.Equal(new[] { 1, 2 }, Assert.IsType<int[]>(values[3].Value));
    }

    [Fact]
    public void NestedVariantArraysAndEmptyMatricesPreserveTheirWireShape()
    {
        using var encoder = new BinaryEncoder();
        VariantCodec.Encode(encoder, new Variant(new Variant[,] { { new(Array.Empty<Variant>()), new(1) } }));
        var decoded = VariantCodec.Decode(new BinaryDecoder(encoder.ToByteArray()));
        Assert.Equal(new[] { 1, 2 }, decoded.Dimensions);
        Assert.Empty(Assert.IsType<Variant[]>(Assert.IsType<Variant[]>(decoded.Value)[0].Value));
        encoder.Reset();
        VariantCodec.Encode(encoder, new Variant(new int[0, 2]));
        Assert.Equal(new byte[] { 0x86, 0, 0, 0, 0 }, encoder.ToByteArray());
        foreach (var dimensions in new[] { new[] { 2 }, new[] { 0, 2 } })
        {
            var array = new int[dimensions[0]];
            Assert.Throws<UaException>(() => VariantCodec.Encode(encoder, new Variant(array) { Dimensions = dimensions }));
            encoder.Reset();
            encoder.WriteByte(0xC6);
            encoder.WriteInt32(array.Length);
            foreach (var value in array) encoder.WriteInt32(value);
            encoder.WriteInt32(dimensions.Length);
            foreach (var dimension in dimensions) encoder.WriteInt32(dimension);
            Assert.Throws<UaException>(() => VariantCodec.Decode(new BinaryDecoder(encoder.ToByteArray())));
        }
    }

    [Fact]
    public void VariantNestingLimitResetsAfterCodecErrors()
    {
        using var encoder = new BinaryEncoder();
        var items = new Variant[1];
        items[0] = new Variant(items);
        Assert.Throws<UaException>(() => VariantCodec.Encode(encoder, items[0]));
        var decoder = new BinaryDecoder(encoder.ToByteArray().Append((byte)0).ToArray());
        Assert.Throws<UaException>(() => VariantCodec.Decode(decoder));
        Assert.Equal(VariantType.Null, VariantCodec.Decode(decoder).VariantType);
        encoder.Reset();
        VariantCodec.Encode(encoder, new Variant(42));
        Assert.Equal(42, VariantCodec.Decode(new BinaryDecoder(encoder.ToByteArray())).Value);
    }

    [Fact]
    public void MonitoringParametersCarryFilterAndQueueSettings()
    {
        using var filter = new BinaryEncoder();
        filter.WriteUInt32(1);
        filter.WriteUInt32(1);
        filter.WriteDouble(0.5);
        using var encoder = new BinaryEncoder();
        new MonitoringParameters
        {
            Filter = new ExtensionObject(new NodeId(724u), filter.ToByteArray()),
            QueueSize = 9, DiscardOldest = false
        }.Encode(encoder);
        using var reader = new Opc.Ua.BinaryDecoder(encoder.ToByteArray(), Opc.Ua.ServiceMessageContext.GlobalContext);
        var parameters = new Opc.Ua.MonitoringParameters();
        parameters.Decode(reader);
        var decoded = Assert.IsType<Opc.Ua.DataChangeFilter>(parameters.Filter.Body);
        Assert.Equal(0.5, decoded.DeadbandValue);
        Assert.Equal(9u, parameters.QueueSize);
        Assert.False(parameters.DiscardOldest);
    }

    [Fact]
    public void NullArrayPreservesItsTypeAndNullLength()
    {
        byte[] bytes = { 0x86, 255, 255, 255, 255 };
        var value = VariantCodec.Decode(new BinaryDecoder(bytes));
        Assert.True(value.IsArray);
        Assert.Null(value.Value);
        Assert.Equal(VariantType.Int32, value.VariantType);
        using var encoder = new BinaryEncoder();
        VariantCodec.Encode(encoder, value);
        Assert.Equal(bytes, encoder.ToByteArray());
    }

    [Fact]
    public void ByteArrayRemainsDistinctFromByteString()
    {
        byte[] bytes = { 7, 8, 255 };
        using var encoder = new BinaryEncoder();
        VariantCodec.Encode(encoder, new Variant(bytes, VariantType.Byte));
        var encoded = encoder.ToByteArray();
        Assert.Equal(0x83, encoded[0]);
        var decoded = VariantCodec.Decode(new BinaryDecoder(encoded));
        Assert.True(decoded.IsArray);
        Assert.Equal(bytes, Assert.IsType<byte[]>(decoded.Value));
        using var reference = new Opc.Ua.BinaryDecoder(encoded, Opc.Ua.ServiceMessageContext.GlobalContext);
        Assert.Equal(bytes, Assert.IsType<byte[]>(reference.ReadVariant(null).Value));
        Assert.False(new Variant(bytes).IsArray);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void MatricesInteroperateWithOpcf(bool clrMatrix)
    {
        var value = clrMatrix ? new Variant(new int[,] { { 1, 2 }, { 3, 4 } })
            : new Variant(new[] { 1, 2, 3, 4 }) { Dimensions = new[] { 2, 2 } };
        using var encoder = new BinaryEncoder();
        VariantCodec.Encode(encoder, value);
        using var reference = new Opc.Ua.BinaryDecoder(encoder.ToByteArray(), Opc.Ua.ServiceMessageContext.GlobalContext);
        var matrix = Assert.IsType<Opc.Ua.Matrix>(reference.ReadVariant(null).Value);
        Assert.Equal(new[] { 2, 2 }, matrix.Dimensions);
        Assert.Equal(new[] { 1, 2, 3, 4 }, Assert.IsType<int[]>(matrix.Elements));

        using var referenceEncoder = new Opc.Ua.BinaryEncoder(Opc.Ua.ServiceMessageContext.GlobalContext);
        referenceEncoder.WriteVariant(null, new Opc.Ua.Variant(matrix));
        var decoded = VariantCodec.Decode(new BinaryDecoder(referenceEncoder.CloseAndReturnBuffer()));
        Assert.Equal(new[] { 2, 2 }, decoded.Dimensions);
        Assert.Equal(new[] { 1, 2, 3, 4 }, Assert.IsType<int[]>(decoded.Value));
    }

    public static IEnumerable<object[]> TimestampMasks => Enumerable.Range(0, 16).Select(i => new object[] { i });

    [Theory]
    [MemberData(nameof(TimestampMasks))]
    public void DataValueFieldsMatchStandardOrder(int mask)
    {
        var source = new DateTime(2026, 9, 24, 0, 0, 0, DateTimeKind.Utc);
        var expected = new DataValue(new Variant(42))
        {
            StatusCode = StatusCode.Good,
            SourceTimestamp = (mask & 1) != 0 ? source : null,
            ServerTimestamp = (mask & 2) != 0 ? source.AddSeconds(1) : null,
            SourcePicoseconds = (mask & 4) != 0 ? (ushort)123 : null,
            ServerPicoseconds = (mask & 8) != 0 ? (ushort)456 : null
        };
        using var encoder = new BinaryEncoder();
        expected.Encode(encoder);
        var bytes = encoder.ToByteArray();
        // Build the standard field order independently of DataValue.Encode.
        using var wire = new BinaryEncoder();
        wire.WriteByte(bytes[0]);
        VariantCodec.Encode(wire, new Variant(42));
        if ((mask & 1) != 0) wire.WriteDateTime(source);
        if ((mask & 5) == 5) wire.WriteUInt16(123);
        if ((mask & 2) != 0) wire.WriteDateTime(source.AddSeconds(1));
        if ((mask & 10) == 10) wire.WriteUInt16(456);
        Assert.Equal(wire.ToByteArray(), bytes);
        var actual = DataValue.Decode(new BinaryDecoder(wire.ToByteArray()));
        Assert.Equal(expected.SourceTimestamp, actual.SourceTimestamp);
        Assert.Equal(expected.ServerTimestamp, actual.ServerTimestamp);
        Assert.Equal(expected.SourceTimestamp.HasValue ? expected.SourcePicoseconds : null, actual.SourcePicoseconds);
        Assert.Equal(expected.ServerTimestamp.HasValue ? expected.ServerPicoseconds : null, actual.ServerPicoseconds);
        // OPCF normalizes picoseconds when the corresponding timestamp is absent.
        if (((mask & 4) == 0 || (mask & 1) != 0) && ((mask & 8) == 0 || (mask & 2) != 0))
        {
            using var reference = new Opc.Ua.BinaryDecoder(bytes, Opc.Ua.ServiceMessageContext.GlobalContext);
            var result = reference.ReadDataValue(null);
            if (expected.SourceTimestamp.HasValue) Assert.Equal(source, result.SourceTimestamp);
            if (expected.ServerTimestamp.HasValue) Assert.Equal(source.AddSeconds(1), result.ServerTimestamp);
            Assert.Equal(expected.SourcePicoseconds ?? 0, result.SourcePicoseconds);
            Assert.Equal(expected.ServerPicoseconds ?? 0, result.ServerPicoseconds);
        }
    }

    [Theory]
    [InlineData("ns=2;s=Line;Part", "Line;Part")]
    [InlineData("ns=2;s= Line;Part ", " Line;Part ")]
    [InlineData("ns=2;s=ns=3;i=12", "ns=3;i=12")]
    public void NodeIdPreservesEntireStringIdentifier(string text, string identifier)
    {
        var node = NodeId.Parse(text);
        Assert.Equal(identifier, node.Identifier);
        Assert.Equal(node, NodeId.Parse(node.ToString()));
        Assert.Equal(identifier, Opc.Ua.NodeId.Parse(text).Identifier);
    }

    [Fact]
    public void OpaqueNodeIdsUseContentEqualityAndExpandedMetadata()
    {
        var left = new NodeId(new byte[] { 1, 2 }, 2);
        var right = new NodeId(new byte[] { 1, 2 }, 2);
        Assert.Equal(left, right);
        Assert.Equal(left.GetHashCode(), right.GetHashCode());
        Assert.Equal(0, left.CompareTo(right));
        right.ServerIndex = 1;
        Assert.NotEqual(left, right);
        left.NamespaceUri = "urn:line;station";
        Assert.Equal(left, NodeId.Parse(left.ToString()));
        Assert.NotEqual(0, left.CompareTo(new NodeId("1", 2)));
    }

    [Fact]
    public void MalformedCountsAreRejectedBeforeLargeAllocation()
    {
        using var encoder = new BinaryEncoder();
        encoder.WriteUInt32(1);
        encoder.WriteInt32(100_000);
        var bytes = encoder.ToByteArray();
        Assert.Throws<InvalidOperationException>(() => PublishResult.Decode(new BinaryDecoder(bytes)));
        long before = GC.GetAllocatedBytesForCurrentThread();
        Assert.Throws<InvalidOperationException>(() => PublishResult.Decode(new BinaryDecoder(bytes)));
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 32_000);
        Assert.Throws<InvalidOperationException>(() => new BinaryDecoder(BitConverter.GetBytes(-2)).ReadByteString());
        Assert.Throws<InvalidOperationException>(() => new BinaryDecoder(new byte[1]).Skip(int.MaxValue));
    }

    [Fact]
    public void EndpointSelectionNeverDowngradesOrAcceptsForeignPolicyUri()
    {
        var endpoint = new EndpointDescription { SecurityPolicyUri = "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256", SecurityMode = MessageSecurityMode.Sign };
        Assert.Null(ConnectionOrchestrator.SelectEndpoint(new[] { endpoint }, "Basic256Sha256", MessageSecurityMode.SignAndEncrypt));
        endpoint.SecurityMode = MessageSecurityMode.SignAndEncrypt;
        Assert.Same(endpoint, ConnectionOrchestrator.SelectEndpoint(new[] { endpoint }, "Basic256Sha256", MessageSecurityMode.SignAndEncrypt));
        endpoint.SecurityPolicyUri = "https://untrusted.example/#Basic256Sha256";
        Assert.Null(ConnectionOrchestrator.SelectEndpoint(new[] { endpoint }, "Basic256Sha256", MessageSecurityMode.SignAndEncrypt));
    }

    [Fact]
    public async Task EncodeFailureReturnsPoolLeaseAndCredentialsNeverEnterLogs()
    {
        var messages = new List<string>();
        using var socket = new UaSocketClient(logger: new DelegateLogger((_, _, msg) => messages.Add(msg), LogLevel.Debug));
        var before = BinaryEncoderPool.GetStatistics();
        await Assert.ThrowsAsync<InvalidOperationException>(() => socket.SendRequestAsync(new ThrowingRequest()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => socket.SendRequestNoWait(new ThrowingRequest()));
        var after = BinaryEncoderPool.GetStatistics();
        Assert.Equal(after.Rents - before.Rents, after.Returns - before.Returns);
        const string secret = "audit-dummy-password";
        await Assert.ThrowsAsync<InvalidOperationException>(() => socket.SendRequestAsync(new ActivateSessionRequest
        {
            Parameters = new ActivateSessionParameters { UserIdentity = UserIdentityToken.CreateUserName("audit", secret, "none") }
        }));
        var hex = BitConverter.ToString(Encoding.UTF8.GetBytes(secret)).Replace("-", " ");
        Assert.DoesNotContain(messages, m => m.Contains(secret) || m.Contains(hex));
    }

    private sealed class ThrowingRequest : IEncodable
    {
        public void Encode(BinaryEncoder encoder)
        {
            encoder.WriteString("sensitive test payload");
            throw new InvalidOperationException("Expected encoder failure");
        }
    }
}
