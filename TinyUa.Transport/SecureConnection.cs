using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using TinyUa.Core.Binary;
using TinyUa.Core.Logging;
using TinyUa.Core.Security;
using TinyUa.Core.Types;

namespace TinyUa.Transport
{
    internal class ChannelSecurityToken
    {
        internal uint ChannelId { get; set; }
        internal uint TokenId { get; set; }
        internal DateTime CreatedAt { get; set; }
        internal uint RevisedLifetime { get; set; }

        /// <summary>
        /// Local monotonic stamp of when this token was installed, from
        /// <see cref="Environment.TickCount64"/>. Lifetime is judged against this rather than
        /// <see cref="CreatedAt"/>: that one carries the peer's wall clock, which on embedded
        /// servers is routinely unsynchronised, mis-zoned, or sent as zero.
        /// </summary>
        internal long InstalledTicks { get; set; }

        internal ChannelSecurityToken()
        {
            ChannelId = 0;
            TokenId = 0;
            CreatedAt = DateTime.MinValue;
            RevisedLifetime = 0;
            InstalledTicks = 0;
        }
    }

    internal sealed record AbortedMessage(uint RequestId, StatusCode Status, string? Reason);

    internal class SecureConnection
    {
        private const uint RolloverThreshold = uint.MaxValue - 1024;
        // The negotiated chunk size limits one packet, but an unbounded stream of intermediate
        // chunks could still retain arbitrary memory before a final chunk arrives.
        private const int MaxIncomingChunkCount = 1024;
        private const int MaxIncomingMessageSize = 64 * 1024 * 1024;
        private int _receiveMessageLimit = MaxIncomingMessageSize;
        private int _receiveChunkLimit = MaxIncomingChunkCount;
        private uint _sendMessageLimit;
        private uint _sendChunkLimit;
        internal uint SessionRequestLimit { get; set; }

        internal void SetReceiveLimits(uint messageSize, uint chunkCount)
        {
            _receiveMessageLimit = messageSize == 0 ? MaxIncomingMessageSize : (int)Math.Min(messageSize, MaxIncomingMessageSize);
            _receiveChunkLimit = chunkCount == 0 ? MaxIncomingChunkCount : (int)Math.Min(chunkCount, MaxIncomingChunkCount);
        }

        internal uint ReceiveMessageLimit => (uint)_receiveMessageLimit;
        internal uint ReceiveChunkLimit => (uint)_receiveChunkLimit;

        private void ValidateSend(int bodyLength, int chunks, byte[] messageType)
        {
            if ((SessionRequestLimit != 0 && bodyLength > SessionRequestLimit && MessageType.Equals(messageType, MessageType.SecureMessage))
                || (_sendMessageLimit != 0 && bodyLength > _sendMessageLimit)
                || (_sendChunkLimit != 0 && chunks > _sendChunkLimit))
                throw new UaException(0x80B80000, "Request exceeds the server's negotiated message/chunk limit.");
        }
        private uint _sequenceNumber;
        private uint? _peerSequenceNumber;
        private readonly List<MessageChunk> _incomingParts;
        // Returning true transfers all body leases to the receiving request.
        internal Func<uint, IReadOnlyList<MessageChunk>, bool>? TryTakeResponseChunks { get; set; }
        private bool _isOpen;
        private bool _allowPrevToken;
        private int _maxChunkSize;
        private int _incomingMessageSize;
        private readonly object _tokenLock = new();

        internal SecurityPolicy SecurityPolicy { get; private set; }
        internal ChannelSecurityToken SecurityToken { get; }
        internal ChannelSecurityToken NextSecurityToken { get; }
        internal ChannelSecurityToken PrevSecurityToken { get; }
        internal byte[]? LocalNonce { get; private set; }
        internal byte[]? RemoteNonce { get; private set; }
        private byte[]? _nextLocalNonce;
        private byte[]? _nextRemoteNonce;

        internal SecureConnection(SecurityPolicy securityPolicy)
        {
            SecurityPolicy = securityPolicy ?? new NoneSecurityPolicy();
            _sequenceNumber = 0;
            _peerSequenceNumber = null;
            _incomingParts = new List<MessageChunk>();
            _isOpen = false;
            _allowPrevToken = false;
            _maxChunkSize = 65536;
            _incomingMessageSize = 0;

            SecurityToken = new ChannelSecurityToken();
            NextSecurityToken = new ChannelSecurityToken();
            PrevSecurityToken = new ChannelSecurityToken();
        }

        internal bool IsOpen => _isOpen;

        internal void SetChannel(ChannelSecurityToken token, SecurityTokenRequestType requestType, byte[]? clientNonce, byte[]? serverNonce = null)
        {
            lock (_tokenLock)
            {
                if (requestType == SecurityTokenRequestType.Issue)
                {
                    PrevSecurityToken.TokenId = NextSecurityToken.TokenId = 0;
                    _nextLocalNonce = _nextRemoteNonce = null;
                    SecurityToken.ChannelId = token.ChannelId;
                    SecurityToken.TokenId = token.TokenId;
                    SecurityToken.CreatedAt = token.CreatedAt;
                    SecurityToken.InstalledTicks = Environment.TickCount64;
                    SecurityToken.RevisedLifetime = token.RevisedLifetime;

                    LocalNonce = clientNonce;
                    RemoteNonce = serverNonce;

                    _isOpen = true;

                    SecurityDebugLogger.LogStage("SecureConnection.SetChannel",
                        ("requestType", "Issue"),
                        ("channelId", SecurityToken.ChannelId),
                        ("tokenId", SecurityToken.TokenId),
                        ("revisedLifetime", SecurityToken.RevisedLifetime),
                        ("clientNonceLen", clientNonce?.Length ?? -1),
                        ("serverNonceLen", serverNonce?.Length ?? -1),
                        ("policy", SecurityPolicy.Uri));

                    SecurityPolicy.MakeLocalSymmetricKey(RemoteNonce, LocalNonce);
                    SecurityPolicy.MakeRemoteSymmetricKey(LocalNonce, RemoteNonce);
                }
                else
                {
                    NextSecurityToken.ChannelId = token.ChannelId;
                    NextSecurityToken.TokenId = token.TokenId;
                    NextSecurityToken.CreatedAt = token.CreatedAt;
                    NextSecurityToken.InstalledTicks = Environment.TickCount64;
                    NextSecurityToken.RevisedLifetime = token.RevisedLifetime;

                    _nextLocalNonce = clientNonce;
                    _nextRemoteNonce = serverNonce;

                    SecurityDebugLogger.LogStage("SecureConnection.SetChannel",
                        ("requestType", "Renew"),
                        ("channelId", NextSecurityToken.ChannelId),
                        ("tokenId", NextSecurityToken.TokenId),
                        ("clientNonceLen", clientNonce?.Length ?? -1),
                        ("serverNonceLen", serverNonce?.Length ?? -1),
                        ("policy", SecurityPolicy.Uri));
                }

                _allowPrevToken = true;
            }
        }

        internal OpenSecureChannelResult Open(OpenSecureChannelParameters parameters, IServerContext server)
        {
            var response = new OpenSecureChannelResult
            {
                ServerNonce = RandomNumberGenerator.GetBytes(SecurityPolicy.NonceLength)
            };

            if (!_isOpen || parameters.RequestType == SecurityTokenRequestType.Issue)
            {
                LocalNonce = response.ServerNonce;
                RemoteNonce = parameters.ClientNonce;
                _isOpen = true;
                SecurityToken.TokenId = 13;
                SecurityToken.ChannelId = server.GetNewChannelId();
                SecurityToken.RevisedLifetime = parameters.RequestedLifetime;
                SecurityToken.CreatedAt = DateTime.UtcNow;
                SecurityToken.InstalledTicks = Environment.TickCount64;

                response.SecurityToken = SecurityToken;

                SecurityPolicy.MakeLocalSymmetricKey(RemoteNonce, LocalNonce);
                SecurityPolicy.MakeRemoteSymmetricKey(LocalNonce, RemoteNonce);
            }
            else
            {
                _nextLocalNonce = response.ServerNonce;
                _nextRemoteNonce = parameters.ClientNonce;
                NextSecurityToken.ChannelId = SecurityToken.ChannelId;
                NextSecurityToken.TokenId = SecurityToken.TokenId + 1;
                NextSecurityToken.RevisedLifetime = parameters.RequestedLifetime;
                NextSecurityToken.CreatedAt = DateTime.UtcNow;
                NextSecurityToken.InstalledTicks = Environment.TickCount64;

                response.SecurityToken = NextSecurityToken;
            }

            return response;
        }

        internal void Close()
        {
            _isOpen = false;
            ClearIncoming();
        }

        /// <summary>
        /// Stores a renewed token and switches sending to it in one step. The caller must hold
        /// the transport send lock so no chunk is signed with a key that does not match its
        /// header TokenId while the local symmetric key is replaced.
        /// </summary>
        internal void InstallRenewedToken(ChannelSecurityToken token, byte[]? clientNonce, byte[]? serverNonce)
        {
            lock (_tokenLock)
            {
                SetChannel(token, SecurityTokenRequestType.Renew, clientNonce, serverNonce);
                RevolveTokens();
            }
        }

        internal void RevolveTokens()
        {
            lock (_tokenLock)
            {
                // Idempotent: a second revolve without a pending token would otherwise copy the
                // empty Next slot into Current and zero the channel/token ids.
                if (NextSecurityToken.TokenId == 0) return;

                // If the peer sent no MSG during the last lifetime, receive keys are
                // still one generation behind. Catch up before advancing the nonce pair.
                if (PrevSecurityToken.TokenId != 0) RetirePreviousToken();

                PrevSecurityToken.ChannelId = SecurityToken.ChannelId;
                PrevSecurityToken.TokenId = SecurityToken.TokenId;
                PrevSecurityToken.CreatedAt = SecurityToken.CreatedAt;
                PrevSecurityToken.InstalledTicks = SecurityToken.InstalledTicks;
                PrevSecurityToken.RevisedLifetime = SecurityToken.RevisedLifetime;

                SecurityToken.ChannelId = NextSecurityToken.ChannelId;
                SecurityToken.TokenId = NextSecurityToken.TokenId;
                SecurityToken.CreatedAt = NextSecurityToken.CreatedAt;
                SecurityToken.InstalledTicks = NextSecurityToken.InstalledTicks;
                SecurityToken.RevisedLifetime = NextSecurityToken.RevisedLifetime;

                NextSecurityToken.ChannelId = 0;
                NextSecurityToken.TokenId = 0;
                NextSecurityToken.CreatedAt = DateTime.MinValue;
                NextSecurityToken.InstalledTicks = 0;
                NextSecurityToken.RevisedLifetime = 0;

                LocalNonce = _nextLocalNonce;
                RemoteNonce = _nextRemoteNonce;
                _nextLocalNonce = _nextRemoteNonce = null;
                SecurityPolicy.MakeLocalSymmetricKey(RemoteNonce, LocalNonce);
            }
        }

        internal byte[] MessageToBinary(byte[] message, byte[]? messageType = null, uint requestId = 0)
            => MessageToBinaryCore(new ArraySegment<byte>(message), messageType ?? MessageType.SecureMessage, requestId);

        private byte[] MessageToBinaryCore(ArraySegment<byte> message, byte[] messageType, uint requestId)
        {
            var chunks = CreateMessageChunks(message, messageType, requestId);

            if (chunks.Count == 1)
                return chunks[0].ToBinary();

            var buffers = new byte[chunks.Count][];
            var total = 0;
            for (int i = 0; i < chunks.Count; i++)
            {
                buffers[i] = chunks[i].ToBinary();
                total += buffers[i].Length;
            }

            var result = new byte[total];
            var offset = 0;
            foreach (var buffer in buffers)
            {
                Buffer.BlockCopy(buffer, 0, result, offset, buffer.Length);
                offset += buffer.Length;
            }

            return result;
        }

        internal int SymmetricBodyCapacity => MessageChunk.MaxBodySize(SecurityPolicy.SymmetricCryptography, _maxChunkSize);

        internal List<MessageChunk> CreateWriteChunks(ChunkedWriteBuffer pages, uint requestId)
        {
            ValidateSend(pages.Length, pages.Count, MessageType.SecureMessage);
            var chunks = new List<MessageChunk>(pages.Count);
            var channelId = SecurityToken.ChannelId;
            var tokenId = SecurityToken.TokenId;
            for (int i = 0; i < pages.Count; i++)
            {
                var chunk = MessageChunk.FromWritePage(SecurityPolicy, pages[i], i == pages.Count - 1);
                chunk.MessageHeader.ChannelId = channelId;
                ((SymmetricAlgorithmHeader)chunk.SecurityHeader).TokenId = tokenId;
                chunk.SequenceHeader.RequestId = requestId;
                chunk.SequenceHeader.SequenceNumber = NextSequenceNumber();
                chunks.Add(chunk);
            }
            return chunks;
        }

        /// <summary>Builds independently sendable chunks and assigns their sequence numbers.</summary>
        internal List<MessageChunk> CreateMessageChunks(ArraySegment<byte> message, byte[] messageType, uint requestId)
        {
            var capacity = MessageChunk.MaxBodySize(SecurityPolicy.SymmetricCryptography, _maxChunkSize);
            if (capacity <= 0) throw new UaException(0x80B80000, "Negotiated chunk cannot contain a message body.");
            var count = MessageType.Equals(messageType, MessageType.SecureOpen) ? 1
                : Math.Max(1, checked((int)(((long)message.Count + capacity - 1) / capacity)));
            ValidateSend(message.Count, count, messageType);
            uint channelId = SecurityToken.ChannelId;
            uint tokenId = SecurityToken.TokenId;

            if (MessageType.Equals(messageType, MessageType.SecureOpen))
            {
                var crypto = SecurityPolicy.AsymmetricCryptography;
                var payload = checked(8 + message.Count);
                var plain = checked(payload + crypto.Padding(payload).Length + crypto.SignatureSize);
                var protectedSize = crypto.PlainBlockSize > 1
                    ? checked(plain / crypto.PlainBlockSize * crypto.EncryptedBlockSize) : plain;
                var securityHeaderSize = 12 + System.Text.Encoding.UTF8.GetByteCount(SecurityPolicy.Uri)
                    + (SecurityPolicy.SenderCertificate?.Length ?? 0) + (SecurityPolicy.ReceiverThumbprint?.Length ?? 0);
                if ((long)12 + securityHeaderSize + protectedSize > _maxChunkSize)
                    throw new UaException(0x80B80000, "OpenSecureChannel exceeds the negotiated chunk limit.");
                if (!_isOpen)
                {
                    channelId = 0;
                }
                tokenId = 0;
            }

            var chunks = MessageChunk.MessageToChunks(
                SecurityPolicy,
                message,
                _maxChunkSize,
                messageType,
                channelId,
                requestId,
                tokenId);

            foreach (var chunk in chunks)
            {
                chunk.SequenceHeader.SequenceNumber = NextSequenceNumber();
            }
            return chunks;
        }

        private uint NextSequenceNumber()
        {
            // Legacy sequence numbers may wrap only after crossing the receiver's threshold.
            _sequenceNumber = _sequenceNumber > RolloverThreshold ? 1 : _sequenceNumber + 1;
            return _sequenceNumber;
        }

        internal byte[] MessageToBinary(ArraySegment<byte> body, byte[]? messageType = null, uint requestId = 0)
        {
            messageType ??= MessageType.SecureMessage;
            ValidateSend(body.Count, 1, messageType);

            if (MessageType.Equals(messageType, MessageType.SecureOpen))
                return MessageToBinaryCore(body, messageType, requestId);

            var crypto = SecurityPolicy.SymmetricCryptography;

            if (crypto.SignatureSize == 0 && crypto.PlainBlockSize <= 1)
            {
                int maxBodySize = MessageChunk.MaxBodySize(crypto, _maxChunkSize);
                if (body.Count <= maxBodySize)
                {
                    var sequenceNumber = NextSequenceNumber();

                    int totalSize = 24 + body.Count;
                    var result = new byte[totalSize];

                    var mt = messageType;
                    result[0] = mt[0];
                    result[1] = mt[1];
                    result[2] = mt[2];
                    result[3] = ChunkType.Single;
                    int bodySize = 12 + body.Count;
                    BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4), (uint)(bodySize + 12));
                    BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(8), SecurityToken.ChannelId);

                    BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(12), SecurityToken.TokenId);

                    BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(16), sequenceNumber);
                    BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(20), requestId);

                    if (body.Count > 0)
                        Buffer.BlockCopy(body.Array!, body.Offset, result, 24, body.Count);

                    return result;
                }
            }

            return MessageToBinaryCore(body, messageType, requestId);
        }

        /// <summary>
        /// Writes the fixed 24-byte MSG frame prefix for an unsecured single chunk. The caller
        /// writes it into the space reserved by the request encoder, avoiding a full body copy.
        /// </summary>
        internal bool TryWriteUnsecuredMessageHeader(
            ArraySegment<byte> body, byte[] messageType, uint requestId, Span<byte> destination)
        {
            ValidateSend(body.Count, 1, messageType);
            if (destination.Length < 24
                || MessageType.Equals(messageType, MessageType.SecureOpen)
                || SecurityPolicy.SymmetricCryptography.SignatureSize != 0
                || SecurityPolicy.SymmetricCryptography.PlainBlockSize > 1
                || body.Count > MessageChunk.MaxBodySize(SecurityPolicy.SymmetricCryptography, _maxChunkSize))
            {
                return false;
            }

            var sequenceNumber = NextSequenceNumber();
            destination[0] = messageType[0];
            destination[1] = messageType[1];
            destination[2] = messageType[2];
            destination[3] = ChunkType.Single;
            BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(4, 4), (uint)(24 + body.Count));
            BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(8, 4), SecurityToken.ChannelId);
            BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(12, 4), SecurityToken.TokenId);
            BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(16, 4), sequenceNumber);
            BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(20, 4), requestId);
            return true;
        }

        internal object? ReceiveFromHeaderAndBody(Header header, byte[] body)
            => ReceiveFromHeaderAndBody(header, new ArraySegment<byte>(body));

        /// <summary>
        /// Decodes a frame whose body still resides in the receive ring buffer. The frame is only
        /// borrowed for this synchronous call; message payloads that outlive it are copied by the
        /// decoder, which avoids the former full-frame body allocation on every receive.
        /// </summary>
        internal object? ReceiveFromHeaderAndBody(Header header, ArraySegment<byte> body)
        {

            if (body.Array == null)
                throw new ArgumentException("Frame body must have an array backing.", nameof(body));

            if (header.IsSecureMessage || header.IsSecureClose)
            {
                if (header.ChannelId != SecurityToken.ChannelId)
                    throw new UaException(0x80220000, "Unrecognized secure channel.");
                var decoder = new BinaryDecoder(body.Array, body.Offset, body.Count);
                var securityHeader = SymmetricAlgorithmHeader.Decode(decoder);
                var chunk = new MessageChunk(SecurityPolicy.SymmetricCryptography)
                {
                    MessageHeader = header,
                    SecurityHeader = securityHeader
                };
                lock (_tokenLock)
                {
                    CheckSymmetricHeader(securityHeader);
                    MessageChunk.DecryptInto(chunk, decoder, poolIntermediate: true);
                }
                return Receive(chunk);
            }

            if (header.IsSecureOpen)
            {
                if (_isOpen && header.ChannelId != SecurityToken.ChannelId)
                    throw new UaException(0x80220000, "Renewal used a different secure channel.");
                var chunk = MessageChunk.FromHeaderAndBody(SecurityPolicy, header,
                    new BinaryDecoder(body.Array, body.Offset, body.Count));
                return Receive(chunk);
            }

            if (header.IsHello)
            {
                var hello = Hello.Decode(new BinaryDecoder(body.Array, body.Offset, body.Count));
                _maxChunkSize = (int)hello.ReceiveBufferSize;
                return hello;
            }

            if (header.IsAcknowledge)
            {
                var ack = Acknowledge.Decode(new BinaryDecoder(body.Array, body.Offset, body.Count));
                ApplyAcknowledge(ack);
                return ack;
            }

            if (header.IsError)
            {
                var error = ErrorMessage.Decode(new BinaryDecoder(body.Array, body.Offset, body.Count));
                return error;
            }

            throw new UaException(0x80000000, $"Unsupported message type: {MessageType.ToString(header.MessageType)}");
        }

        internal void ApplyAcknowledge(Acknowledge acknowledge, uint localSendBufferSize = 65536)
        {
            // ReceiveBufferSize is the peer's incoming chunk limit; SendBufferSize describes
            // its outgoing direction. These sizes need not be equal on embedded servers.
            if (acknowledge.ReceiveBufferSize < 8192 || localSendBufferSize < 8192)
                throw new UaException(0x80810000, "Negotiated UA TCP buffer size is smaller than 8192 bytes.");
            _maxChunkSize = checked((int)Math.Min(localSendBufferSize, acknowledge.ReceiveBufferSize));
            _sendMessageLimit = acknowledge.MaxMessageSize;
            _sendChunkLimit = acknowledge.MaxChunkCount;
        }

        private void CheckSymmetricHeader(SymmetricAlgorithmHeader header)
        {
            if (_isOpen && header.TokenId == SecurityToken.TokenId) CheckTokenLifetime(SecurityToken);
            if (header.TokenId != SecurityToken.TokenId)
            {
                if (NextSecurityToken.TokenId == 0 || header.TokenId != NextSecurityToken.TokenId)
                {
                    if (_allowPrevToken && PrevSecurityToken.TokenId != 0 && header.TokenId == PrevSecurityToken.TokenId)
                    {
                        CheckTokenLifetime(PrevSecurityToken);
                        return;
                    }
                    throw new UaException(0x80870000, $"Invalid security token id: {header.TokenId}");
                }

                CheckTokenLifetime(NextSecurityToken);
                RevolveTokens();
                RetirePreviousToken();
            }

            if (PrevSecurityToken.TokenId != 0)
            {
                RetirePreviousToken();
            }
        }

        /// <summary>
        /// Re-derives the remote symmetric key for the now-current token and clears the previous
        /// token slot. Called once the first message on a rotated token is seen (whether the
        /// rotation was driven by an incoming header or by a local send that revolved the tokens).
        /// </summary>
        private void RetirePreviousToken()
        {
            SecurityPolicy.MakeRemoteSymmetricKey(LocalNonce, RemoteNonce);
            PrevSecurityToken.ChannelId = 0;
            PrevSecurityToken.TokenId = 0;
            PrevSecurityToken.CreatedAt = DateTime.MinValue;
            PrevSecurityToken.InstalledTicks = 0;
            PrevSecurityToken.RevisedLifetime = 0;
        }

        private static void CheckTokenLifetime(ChannelSecurityToken token)
        {
            // Include the receiver's 25% transit allowance and avoid server clock skew.
            if (Environment.TickCount64 - token.InstalledTicks > token.RevisedLifetime * 1.25)
                throw new UaException(0x80870000, "Secure channel token expired.");
        }

        private void ClearIncoming()
        {
            foreach (var part in _incomingParts) part.ReleaseBody();
            _incomingParts.Clear();
            _incomingMessageSize = 0;
        }

        private object? Receive(MessageChunk chunk)
        {
            bool added = false;
            bool retain = false;
            try
            {
                CheckIncomingChunk(chunk);
                if (chunk.MessageHeader.ChunkType == ChunkType.Abort)
                {
                    var error = ErrorMessage.Decode(new BinaryDecoder(chunk.Body.Array!, chunk.Body.Offset, chunk.Body.Count));
                    return new AbortedMessage(chunk.SequenceHeader.RequestId, error.Error, error.Reason);
                }

                if (_incomingParts.Count >= _receiveChunkLimit ||
                    chunk.Body.Count > _receiveMessageLimit - _incomingMessageSize)
                    throw new UaException(0x80000000,
                        $"Incoming message exceeds limits ({_receiveChunkLimit} chunks, {_receiveMessageLimit} bytes)");

                _incomingParts.Add(chunk);
                added = true;
                _incomingMessageSize += chunk.Body.Count;
                if (chunk.MessageHeader.ChunkType == ChunkType.Intermediate)
                {
                    retain = true;
                    return null;
                }
                if (chunk.MessageHeader.ChunkType == ChunkType.Single)
                {
                    if (_incomingMessageSize >= 256 * 1024 && _incomingParts.Count > 1 &&
                        chunk.MessageHeader.IsSecureMessage &&
                        TryTakeResponseChunks?.Invoke(chunk.SequenceHeader.RequestId, _incomingParts) == true)
                    {
                        _incomingParts.Clear();
                        return null;
                    }
                    return new Message(_incomingParts, _incomingMessageSize);
                }

                throw new UaException(0x80000000, $"Unsupported chunk type: {(char)chunk.MessageHeader.ChunkType}");
            }
            finally
            {
                if (!added) chunk.ReleaseBody();
                if (!retain) ClearIncoming();
            }
        }

        private void CheckIncomingChunk(MessageChunk chunk)
        {
            if (_incomingParts.Count > 0)
            {
                if (_incomingParts[0].SequenceHeader.RequestId != chunk.SequenceHeader.RequestId)
                {
                    throw new UaException(0x80130000, $"Wrong request id: {chunk.SequenceHeader.RequestId}");
                }
            }

            var seqNum = chunk.SequenceHeader.SequenceNumber;
            if (_peerSequenceNumber.HasValue)
            {
                // All supported policies use legacy sequence numbers, including Renew.
                const uint maxRolloverSequenceNumber = 1024;

                bool isIncreasing = seqNum == unchecked(_peerSequenceNumber.Value + 1);
                bool isWrap = _peerSequenceNumber.Value > RolloverThreshold
                    && seqNum < maxRolloverSequenceNumber;

                if (!isIncreasing && !isWrap)
                {
                    throw new UaException(0x80880000,
                        $"Out-of-order sequence number {seqNum} after {_peerSequenceNumber.Value}");
                }
            }
            _peerSequenceNumber = seqNum;
        }

    }

    internal enum SecurityTokenRequestType
    {
        Issue = 0,
        Renew = 1
    }

    /// <summary>
    /// Parameters for an OpenSecureChannel service request.
    /// </summary>
    public class OpenSecureChannelParameters
    {
        /// <summary>Gets or sets whether to issue a new token or renew an existing one.</summary>
        internal SecurityTokenRequestType RequestType { get; set; }

        /// <summary>Gets or sets the requested message security mode.</summary>
        internal MessageSecurityMode SecurityMode { get; set; }

        /// <summary>Gets or sets the client-generated nonce for key derivation.</summary>
        internal byte[]? ClientNonce { get; set; }

        /// <summary>Gets or sets the requested lifetime of the security token in milliseconds.</summary>
        internal uint RequestedLifetime { get; set; }
    }

    /// <summary>
    /// Result returned by an OpenSecureChannel service operation.
    /// </summary>
    public class OpenSecureChannelResult
    {
        /// <summary>Gets or sets the server protocol version.</summary>
        internal uint ServerProtocolVersion { get; set; }

        /// <summary>Gets or sets the issued or renewed channel security token.</summary>
        internal ChannelSecurityToken SecurityToken { get; set; } = new ChannelSecurityToken();

        /// <summary>Gets or sets the server-generated nonce used for key derivation.</summary>
        internal byte[]? ServerNonce { get; set; }
    }

    internal interface IServerContext
    {
        uint GetNewChannelId();
    }
}
