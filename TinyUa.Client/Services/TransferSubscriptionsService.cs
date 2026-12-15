using TinyUa.Core;
using TinyUa.Core.Binary;
using TinyUa.Core.Types;

namespace TinyUa.Client.Services;

internal sealed class TransferSubscriptionsRequest(uint[] ids) : IServiceRequest
{
    public RequestHeader RequestHeader { get; set; } = new();

    public void Encode(BinaryEncoder encoder)
    {
        NodeIdCodec.Encode(encoder, new NodeId(841u));
        RequestHeader.Encode(encoder);
        encoder.WriteInt32(ids.Length);
        foreach (uint id in ids) encoder.WriteUInt32(id);
        encoder.WriteBoolean(false); // recover outstanding changes in sequence with Republish
    }
}

internal readonly record struct TransferResult(StatusCode Status, uint[] Available);

internal sealed class TransferSubscriptionsResponse : IServiceResponse, IDecodable<TransferSubscriptionsResponse>
{
    public ResponseHeader ResponseHeader { get; private init; } = null!;
    internal TransferResult[] Results { get; private init; } = [];

    public static TransferSubscriptionsResponse Decode(BinaryDecoder decoder)
    {
        decoder.CheckServiceFault();
        var header = ResponseHeader.Decode(decoder);
        var results = new TransferResult[decoder.ReadBoundedArrayLength(minimumElementSize: 8)];
        for (int i = 0; i < results.Length; i++)
        {
            var status = new StatusCode(decoder.ReadUInt32());
            var available = new uint[decoder.ReadBoundedArrayLength(minimumElementSize: 4)];
            for (int j = 0; j < available.Length; j++) available[j] = decoder.ReadUInt32();
            results[i] = new TransferResult(status, available);
        }
        decoder.SkipDiagnosticInfos();
        return new TransferSubscriptionsResponse { ResponseHeader = header, Results = results };
    }
}
