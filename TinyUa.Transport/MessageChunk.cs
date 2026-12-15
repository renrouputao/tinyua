using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TinyUa.Core.Binary;
using TinyUa.Core.Logging;
using TinyUa.Core.Security;
using TinyUa.Core.Security.Cryptography;
using TinyUa.Core.Types;

namespace TinyUa.Transport
{
    internal class MessageChunk
    {
        private static BinaryEncoder RentEncoder() => BinaryEncoderPool.Rent();

        private static void ReturnEncoder(BinaryEncoder e) => BinaryEncoderPool.Return(e);

        internal Header MessageHeader { get; set; } = null!;
        internal ISecurityHeader SecurityHeader { get; set; } = null!;
        internal SequenceHeader SequenceHeader { get; set; } = new SequenceHeader();
        // Outbound segments borrow the encoder until the asynchronous send completes.
        // Inbound intermediate segments own a lease until reassembly or channel close.
        internal ArraySegment<byte> Body { get; private set; } = ArraySegment<byte>.Empty;
        private BufferLease? _bodyLease;

        internal void ReleaseBody()
        {
            if (_bodyLease == null) return;
            Body = ArraySegment<byte>.Empty;
            _bodyLease.Dispose();
            _bodyLease = null;
        }

        private void CaptureBody(BinaryDecoder decoder, bool poolIntermediate)
        {
            if (!poolIntermediate || MessageHeader.ChunkType != ChunkType.Intermediate)
            {
                Body = decoder.GetRemainingBytes();
                return;
            }
            var bytes = decoder.ReadRemainingSpan();
            _bodyLease = BufferLease.Rent(bytes.Length, BufferSensitivity.Sensitive);
            _bodyLease.Length = bytes.Length;
            bytes.CopyTo(_bodyLease.Span);
            Body = _bodyLease.Segment;
        }
        internal ICryptography Cryptography { get; }

        internal MessageChunk(ICryptography cryptography)
        {
            Cryptography = cryptography;
        }

        internal MessageChunk(SecurityPolicy securityPolicy, byte[]? body = null, byte[]? messageType = null, byte chunkType = ChunkType.Single)
            : this(securityPolicy.SymmetricCryptography)
        {
            messageType ??= MessageType.SecureMessage;
            MessageHeader = new Header(messageType, chunkType);

            if (MessageHeader.IsSecureOpen)
            {
                SecurityHeader = new AsymmetricAlgorithmHeader
                {
                    SecurityPolicyUri = securityPolicy.Uri,
                    SenderCertificate = securityPolicy.SenderCertificate,
                    ReceiverCertificateThumbprint = securityPolicy.ReceiverThumbprint
                };
                Cryptography = securityPolicy.AsymmetricCryptography;
            }
            else
            {
                SecurityHeader = new SymmetricAlgorithmHeader();
            }

            Body = body ?? Array.Empty<byte>();
        }

        internal static MessageChunk FromWritePage(SecurityPolicy policy, ArraySegment<byte> data, bool final)
            => new(policy, chunkType: final ? ChunkType.Single : ChunkType.Intermediate) { Body = data };

        internal static MessageChunk FromBinary(SecurityPolicy securityPolicy, BinaryDecoder decoder)
        {
            var header = Header.Decode(decoder);
            if (header.IsSecureMessage || header.IsSecureOpen || header.IsSecureClose)
            {
                header.ChannelId = decoder.ReadUInt32();
            }
            return FromHeaderAndBody(securityPolicy, header, decoder);
        }

        internal static MessageChunk FromHeaderAndBody(SecurityPolicy securityPolicy, Header header, BinaryDecoder decoder)
        {
            ICryptography crypto;
            ISecurityHeader securityHeader;

            if (header.IsSecureMessage || header.IsSecureClose)
            {
                securityHeader = SymmetricAlgorithmHeader.Decode(decoder);
                crypto = securityPolicy.SymmetricCryptography;
            }
            else if (header.IsSecureOpen)
            {
                var asymmetric = AsymmetricAlgorithmHeader.Decode(decoder);
                if (asymmetric.SecurityPolicyUri != securityPolicy.Uri)
                    throw new UaException(0x80550000, "OpenSecureChannel security policy mismatch.");
                if (securityPolicy.SecurityMode != MessageSecurityMode.None)
                {
                    if (asymmetric.SenderCertificate is not { Length: > 0 } sender ||
                        securityPolicy.ReceiverCertificate == null || !sender.AsSpan().StartsWith(securityPolicy.ReceiverCertificate) ||
                        !SHA1.HashData(securityPolicy.SenderCertificate!).AsSpan().SequenceEqual(asymmetric.ReceiverCertificateThumbprint))
                        throw new UaException(0x80120000, "OpenSecureChannel certificate mismatch.");
                }
                else if (asymmetric.SenderCertificate is { Length: > 0 } || asymmetric.ReceiverCertificateThumbprint is { Length: > 0 })
                    throw new UaException(0x80120000, "Unexpected certificate for None.");
                securityHeader = asymmetric;
                crypto = securityPolicy.AsymmetricCryptography;
            }
            else
            {
                throw new UaException(0x80000000, $"Unsupported message type: {MessageType.ToString(header.MessageType)}");
            }

            var chunk = new MessageChunk(crypto)
            {
                MessageHeader = header,
                SecurityHeader = securityHeader
            };

            DecryptInto(chunk, decoder);
            return chunk;
        }

        /// <summary>
        /// Decrypts, verifies, and unpads the remaining payload of <paramref name="decoder"/>
        /// into the chunk's SequenceHeader and Body. This is the single receive-side unprotect
        /// pipeline, shared by chunk parsing and the client receive loop. The plaintext is
        /// processed via spans over the decrypted buffer — no signature/unpadded copies.
        /// </summary>
        internal static void DecryptInto(MessageChunk chunk, BinaryDecoder decoder, bool poolIntermediate = false)
        {
            if (decoder.Remaining <= 0)
                throw new UaException(0x80130000, "Missing channel sequence header.");

            var crypto = chunk.Cryptography;
            if (crypto.RemoteSignatureSize == 0)
            {
                // Unsecured (None policy / not yet keyed): sequence header + body in the clear.
                chunk.SequenceHeader = SequenceHeader.Decode(decoder);
                chunk.CaptureBody(decoder, poolIntermediate);
                return;
            }

            // Security policy requires a signature. A frame whose ciphertext is shorter than the
            // signature size is truncated or adversarial — it must NOT fall through to the
            // plaintext branch, as that would bypass decryption and signature verification.
            if (decoder.Remaining < crypto.RemoteSignatureSize)
                throw new CryptographicException(
                    $"Ciphertext ({decoder.Remaining} bytes) is shorter than signature size ({crypto.RemoteSignatureSize} bytes) — truncated or forged frame");

            var ciphertext = decoder.ReadRemainingSpan();
            BufferLease? lease = null;
            byte[]? owned = null;
            try
            {
                // For intermediate MSG chunks the verified plaintext itself can
                // serve as the reassembly page. Keep padding and MAC out of Body.
                if (poolIntermediate && chunk.MessageHeader.ChunkType == ChunkType.Intermediate
                    && crypto is AesCryptography aes)
                {
                    lease = BufferLease.Rent(ciphertext.Length, BufferSensitivity.Sensitive);
                    lease.Length = ciphertext.Length;
                    aes.DecryptInto(ciphertext, lease.Span);
                }
                else owned = crypto.Decrypt(ciphertext);
                var decrypted = lease?.Array ?? owned!;
                int length = lease?.Length ?? decrypted.Length;
                int sigLen = crypto.RemoteSignatureSize;
                var plaintext = decrypted.AsSpan(0, length - sigLen);
                var signature = decrypted.AsSpan(length - sigLen, sigLen);

                var headerBytes = EncodeHeaderToBytes(chunk.MessageHeader);
                var securityBytes = EncodeSecurityHeaderToBytes(chunk.SecurityHeader);
                crypto.Verify(headerBytes, securityBytes, plaintext, signature);

                int padSize = crypto.GetPaddingSize(plaintext);
                var bodyDecoder = new BinaryDecoder(decrypted, 0, plaintext.Length - padSize);
                chunk.SequenceHeader = SequenceHeader.Decode(bodyDecoder);
                if (lease == null) chunk.CaptureBody(bodyDecoder, poolIntermediate);
                else
                {
                    chunk.Body = lease.Segment.Slice(bodyDecoder.Position, bodyDecoder.Remaining);
                    chunk._bodyLease = lease;
                    lease = null;
                }
            }
            finally
            {
                lease?.Dispose();
                if (owned != null) CryptographicOperations.ZeroMemory(owned);
            }
        }

        internal byte[] ToBinary()
        {
            using var wire = ToBufferLease();
            return wire.Memory.ToArray();
        }

        /// <summary>
        /// Produces a leased wire chunk for the transport. The caller must retain the lease until
        /// the socket write completes; this keeps transient secure-message packets out of the GC.
        /// </summary>
        internal BufferLease ToBufferLease()
        {

            if (Cryptography.SignatureSize == 0 && Cryptography.PlainBlockSize <= 1
                && SecurityHeader is SymmetricAlgorithmHeader sym)
            {

                int totalSize = 24 + Body.Count;
                var result = BufferLease.Rent(totalSize);
                var bytes = result.Array;

                var mt = MessageHeader.MessageType;
                bytes[0] = mt[0];
                bytes[1] = mt[1];
                bytes[2] = mt[2];
                bytes[3] = MessageHeader.ChunkType;

                int bodySize = 12 + Body.Count;
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4), (uint)(bodySize + 12));
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8), MessageHeader.ChannelId);

                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(12), sym.TokenId);

                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(16), SequenceHeader.SequenceNumber);
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(20), SequenceHeader.RequestId);

                if (Body.Count > 0)
                    Body.AsSpan().CopyTo(bytes.AsSpan(24));

                MessageHeader.BodySize = bodySize;
                result.Length = totalSize;
                return result;
            }

            var encoder = RentEncoder();
            var headerEncoder = RentEncoder();
            var securityEncoder = RentEncoder();
            var bodyEncoder = RentEncoder();
            try
            {
                SecurityHeader.Encode(securityEncoder);
                var securityBytes = securityEncoder.GetBuffer();

                SequenceHeader.Encode(bodyEncoder);
                bodyEncoder.WriteBytes(Body.Array!, Body.Offset, Body.Count);
                int bodyLength = bodyEncoder.Length;

                if (Cryptography.SignatureSize > 0 || Cryptography.PlainBlockSize > 1)
                {
                    var padding = Cryptography.Padding(bodyLength);
                    bodyEncoder.WriteBytes(padding);
                    var paddedBody = bodyEncoder.GetBuffer();

                    int plainSize = paddedBody.Count + Cryptography.SignatureSize;
                    int encryptedSize = Cryptography.PlainBlockSize > 1
                        ? (plainSize / Cryptography.PlainBlockSize) * Cryptography.EncryptedBlockSize
                        : plainSize;

                    MessageHeader.BodySize = securityBytes.Count + encryptedSize;

                    MessageHeader.Encode(headerEncoder);
                    var headerBytes = headerEncoder.GetBuffer();

                    var signature = Cryptography.Sign(headerBytes.AsSpan(), securityBytes.AsSpan(), paddedBody.AsSpan());

                    if (SecurityDebugLogger.IsDebugEnabled && SecurityHeader is AsymmetricAlgorithmHeader asymForVerify)
                    {
                        // The diagnostic verifier is intentionally off the hot path; only it
                        // needs a contiguous signed payload for RSA's public verification API.
                        var signedData = new byte[headerBytes.Count + securityBytes.Count + paddedBody.Count];
                        Buffer.BlockCopy(headerBytes.Array!, headerBytes.Offset, signedData, 0, headerBytes.Count);
                        Buffer.BlockCopy(securityBytes.Array!, securityBytes.Offset, signedData, headerBytes.Count, securityBytes.Count);
                        Buffer.BlockCopy(paddedBody.Array!, paddedBody.Offset, signedData, headerBytes.Count + securityBytes.Count, paddedBody.Count);
                        OpnDiagnostics.SelfVerify(asymForVerify, signedData, signature);
                    }

                    bodyEncoder.WriteBytes(signature);
                    var plaintextWithSig = bodyEncoder.GetBuffer();
                    byte[]? encryptedArray = null;
                    var encrypted = plaintextWithSig;
                    if (!Cryptography.TryEncryptInPlace(plaintextWithSig.AsSpan()))
                    {
                        var temporary = plaintextWithSig.AsSpan().ToArray();
                        try { encryptedArray = Cryptography.Encrypt(temporary); }
                        finally { if (!ReferenceEquals(encryptedArray, temporary)) CryptographicOperations.ZeroMemory(temporary); }
                        encrypted = new ArraySegment<byte>(encryptedArray);
                    }

                    encoder.WriteBytes(headerBytes.Array!, headerBytes.Offset, headerBytes.Count);
                    encoder.WriteBytes(securityBytes.Array!, securityBytes.Offset, securityBytes.Count);
                    encoder.WriteBytes(encrypted.Array!, encrypted.Offset, encrypted.Count);

                    if (SecurityDebugLogger.IsDebugEnabled && SecurityHeader is AsymmetricAlgorithmHeader asymForLog)
                    {
                        // Diagnostic output is deliberately off the normal hot path. Materialize
                        // copies only when debug logging explicitly asks for them.
                        OpnDiagnostics.LogToBinary(asymForLog, MessageHeader, Cryptography,
                            headerBytes.AsSpan().ToArray(), securityBytes.AsSpan().ToArray(), bodyLength, padding, signature,
                            encrypted.AsSpan().ToArray(), plainSize, encryptedSize, encoder.Length);
                    }
                    if (encryptedArray != null) CryptographicOperations.ZeroMemory(encryptedArray);
                }
                else
                {
                    MessageHeader.BodySize = securityBytes.Count + bodyLength;
                    MessageHeader.Encode(encoder);
                    encoder.WriteBytes(securityBytes.Array!, securityBytes.Offset, securityBytes.Count);
                    encoder.WriteBytes(bodyEncoder.GetBuffer().Array!, 0, bodyLength);
                }

                var written = encoder.GetBuffer();
                var result = BufferLease.Rent(written.Count, BufferSensitivity.Sensitive);
                Buffer.BlockCopy(written.Array!, written.Offset, result.Array, 0, written.Count);
                result.Length = written.Count;
                return result;
            }
            finally
            {
                ReturnEncoder(encoder);
                ReturnEncoder(headerEncoder);
                ReturnEncoder(securityEncoder);
                ReturnEncoder(bodyEncoder);
            }
        }

        internal static int MaxBodySize(ICryptography crypto, int maxChunkSize)
        {
            var headerSize = 8 + 4;
            var symmetricHeaderSize = 4;
            var maxEncryptedSize = maxChunkSize - headerSize - symmetricHeaderSize;
            if (crypto.PlainBlockSize > 1)
            {
                var maxPlainSize = (maxEncryptedSize / crypto.EncryptedBlockSize) * crypto.PlainBlockSize;
                return maxPlainSize - 8 - crypto.SignatureSize - crypto.MinPaddingSize;
            }
            return maxEncryptedSize - 8 - crypto.SignatureSize;
        }

        internal static List<MessageChunk> MessageToChunks(
            SecurityPolicy securityPolicy,
            byte[] body,
            int maxChunkSize,
            byte[]? messageType = null,
            uint channelId = 1,
            uint requestId = 1,
            uint tokenId = 1)
            => MessageToChunks(securityPolicy, new ArraySegment<byte>(body), maxChunkSize,
                messageType, channelId, requestId, tokenId);

        internal static List<MessageChunk> MessageToChunks(
            SecurityPolicy securityPolicy,
            ArraySegment<byte> body,
            int maxChunkSize,
            byte[]? messageType = null,
            uint channelId = 1,
            uint requestId = 1,
            uint tokenId = 1)
        {
            messageType ??= MessageType.SecureMessage;
            if (MessageType.Equals(messageType, MessageType.SecureOpen))
            {
                var chunk = new MessageChunk(securityPolicy.AsymmetricCryptography)
                {
                    MessageHeader = new Header(MessageType.SecureOpen, ChunkType.Single),
                    SecurityHeader = new AsymmetricAlgorithmHeader
                    {
                        SecurityPolicyUri = securityPolicy.Uri,
                        SenderCertificate = securityPolicy.SenderCertificate,
                        ReceiverCertificateThumbprint = securityPolicy.ReceiverThumbprint
                    },
                    Body = body
                };
                chunk.MessageHeader.ChannelId = channelId;
                chunk.SequenceHeader.RequestId = requestId;
                return new List<MessageChunk> { chunk };
            }

            var crypto = securityPolicy.SymmetricCryptography;
            // OPC UA Part 6 mandates a minimum negotiated buffer of 8192 bytes. Clamp to that
            // floor so a too-small or not-yet-negotiated maxChunkSize can't yield a non-positive
            // body limit — the previous hardcoded 65536 fallback produced chunks larger than the
            // channel's actual buffer, which a conformant server rejects.
            var maxSize = MaxBodySize(crypto, Math.Max(maxChunkSize, 8192));
            if (maxSize <= 0) maxSize = MaxBodySize(crypto, 8192);

            var chunks = new List<MessageChunk>(body.Count == 0 ? 1 : 1 + (body.Count - 1) / maxSize);
            for (int offset = 0; ; )
            {
                int size = Math.Min(body.Count - offset, maxSize);
                bool last = offset + size == body.Count;
                var chunk = new MessageChunk(securityPolicy, null, messageType,
                    last ? ChunkType.Single : ChunkType.Intermediate)
                {
                    Body = body.Slice(offset, size)
                };
                ((SymmetricAlgorithmHeader)chunk.SecurityHeader).TokenId = tokenId;
                chunk.MessageHeader.ChannelId = channelId;
                chunk.SequenceHeader.RequestId = requestId;
                chunks.Add(chunk);
                if (last) return chunks;
                offset += size;
            }
        }

        public override string ToString()
        {
            return $"MessageChunk({MessageHeader}, {SequenceHeader}, {Body.Count} bytes)";
        }

        internal static byte[] EncodeHeaderToBytes(Header header)
        {
            var enc = RentEncoder();
            try
            {
                header.Encode(enc);
                return enc.ToByteArray();
            }
            finally { ReturnEncoder(enc); }
        }

        internal static byte[] EncodeSecurityHeaderToBytes(ISecurityHeader securityHeader)
        {
            var enc = RentEncoder();
            try
            {
                securityHeader.Encode(enc);
                return enc.ToByteArray();
            }
            finally { ReturnEncoder(enc); }
        }
    }

    internal class Message
    {
        private readonly int _count;
        internal byte[] MessageType { get; }
        internal uint RequestId => SequenceHeader.RequestId;
        internal SequenceHeader SequenceHeader { get; }
        internal ISecurityHeader SecurityHeader { get; }
        internal byte[] Body { get; }

        internal Message(List<MessageChunk> chunks, int totalSize)
        {
            var first = chunks[0];
            _count = chunks.Count;
            MessageType = first.MessageHeader.MessageType;
            SequenceHeader = first.SequenceHeader;
            SecurityHeader = first.SecurityHeader;
            // The final chunk owns an exact array. Intermediate data never escapes the receive loop.
            if (_count == 1)
            {
                Body = first.Body.Array!;
                return;
            }

            Body = GC.AllocateUninitializedArray<byte>(totalSize);
            int offset = 0;
            foreach (var chunk in chunks)
            {
                chunk.Body.AsSpan().CopyTo(Body.AsSpan(offset));
                offset += chunk.Body.Count;
            }
        }

        public override string ToString() => $"Message(Chunks={_count}, RequestId={RequestId})";
    }
}
