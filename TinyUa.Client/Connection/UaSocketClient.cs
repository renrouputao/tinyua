using TinyUa.Core;
using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TinyUa.Core.Logging;
using TinyUa.Core.Binary;
using TinyUa.Core.Security;
using TinyUa.Transport;
using TinyUa.Core.Types;
using TinyUa.Client.Services;
using TinyUa.Client.Subscriptions;

namespace TinyUa.Client.Connection
{
    internal class UaSocketClient : IDisposable
    {
        private readonly int _timeout;
        private readonly SecurityPolicy _securityPolicy;
        private readonly ConcurrentDictionary<uint, TaskCompletionSource<byte[]>> _callbacks;
        private readonly ConcurrentDictionary<uint, Func<byte[], Task>> _responseHandlers = new();
        private readonly ConcurrentDictionary<uint, Task> _startedHandlers = new();
        private readonly SecureConnection _connection;
        private readonly SemaphoreSlim _sendLock = new(1, 1);
        private readonly ILogger _logger;

        private static BinaryEncoder RentEncoder() => BinaryEncoderPool.Rent();

        private static void ReturnEncoder(BinaryEncoder e) => BinaryEncoderPool.Return(e);

        private Socket? _socket;
        private NetworkStream? _stream;
        private CancellationTokenSource? _receiveCts;
        private Task? _receiveTask;
        private volatile bool _running;
        private volatile bool _dead;
        private int _disposed;
        private Exception? _writeFailure;
        private uint _maxReceivePacketSize = 65536;
        private uint _requestId;
        // A late reply to a cancelled call is legitimate. Bound retained IDs even
        // when a peer never sends the missing replies.
        private readonly Queue<uint> _retiredOrder = new();
        private readonly HashSet<uint> _retiredRequests = new();

        private bool RetireRequest(uint id, bool sentWithoutCallback = false)
        {
            lock (_retiredOrder)
            {
                if (!sentWithoutCallback && !_callbacks.TryRemove(id, out _)) return false;
                if (_retiredOrder.Count == 4096) _retiredRequests.Remove(_retiredOrder.Dequeue());
                _retiredOrder.Enqueue(id);
                _retiredRequests.Add(id);
                return true;
            }
        }

        private void CheckLateResponse(uint id)
        {
            lock (_retiredOrder)
            {
                if (_retiredRequests.Remove(id) || !_running) return;
            }
            throw new UaException(0x80130000, "Unexpected response request identifier.");
        }
        private uint _revisedChannelLifetime;
        private uint _ackProtocolVersion;
        private uint _openChannelId;
        internal uint SessionRequestLimit { set => _connection.SessionRequestLimit = value; }
        internal uint ReceiveMessageLimit => _connection.ReceiveMessageLimit;
        private long _lastRequestTicks = Environment.TickCount64;

        internal NodeId AuthenticationToken { get; set; }
        internal bool DebugMode { get; set; }
        internal uint RevisedChannelLifetime => _revisedChannelLifetime;
        internal long ChannelInstalledTicks => _connection.SecurityToken.InstalledTicks;

        internal UaSocketClient(int timeout = 1000, SecurityPolicy? securityPolicy = null, ILogger? logger = null)
        {
            _timeout = timeout;
            _securityPolicy = securityPolicy ?? new NoneSecurityPolicy();
            _callbacks = new ConcurrentDictionary<uint, TaskCompletionSource<byte[]>>();
            _connection = new SecureConnection(_securityPolicy) { TryTakeResponseChunks = TryTakeReadChunks };
            _logger = logger ?? NullLogger.Instance;
            AuthenticationToken = new NodeId();
            DebugMode = false;
            _revisedChannelLifetime = 3600000;
        }

        internal bool IsSecureChannelOpen => _connection.IsOpen;

        /// <summary>
        /// Milliseconds since the last request was written to the wire. Session lifetime is
        /// refreshed by every request the server receives, so this is the reference point for
        /// idle-gated session keep-alive.
        /// </summary>
        internal long IdleMilliseconds => Environment.TickCount64 - Volatile.Read(ref _lastRequestTicks);

        private void MarkRequestSent() => Volatile.Write(ref _lastRequestTicks, Environment.TickCount64);

        internal bool IsAlive => _running && _receiveTask != null && !_receiveTask.IsCompleted;

        internal event Action<Exception?>? ConnectionLost;

        internal async Task ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
        {
            _socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
            _socket.NoDelay = true;

            _socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);

            _socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 10);
            _socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 5);
            _socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 3);

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            if (_timeout > 0) deadline.CancelAfter(_timeout);
            try { await _socket.ConnectAsync(host, port, deadline.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            { throw new TimeoutException("TCP connection timed out."); }
            _stream = new NetworkStream(_socket, true);
        }

        private List<TaskCompletionSource<byte[]>> DrainCallbacksUnderSendLockSync()
        {
            bool got = _sendLock.Wait(TimeSpan.FromSeconds(2));
            try
            {
                var snapshot = new List<TaskCompletionSource<byte[]>>(_callbacks.Values);
                _callbacks.Clear();
                return snapshot;
            }
            finally { if (got) _sendLock.Release(); }
        }

        private async Task<List<TaskCompletionSource<byte[]>>> DrainCallbacksUnderSendLockAsync()
        {
            bool got = await _sendLock.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            try
            {
                var snapshot = new List<TaskCompletionSource<byte[]>>(_callbacks.Values);
                _callbacks.Clear();
                return snapshot;
            }
            finally { if (got) _sendLock.Release(); }
        }

        /// <summary>
        /// Writes a request while the caller owns the send lock and the encoder.
        /// NetworkStream completes the entire write before the encoder returns to the pool.
        /// </summary>
        private async Task<int> WriteMessageAsync(
            ArraySegment<byte> body, byte[] messageType, uint requestId, CancellationToken cancellationToken = default,
            ChunkedWriteBuffer? pages = null)
        {
            if (_dead)
                throw new SocketException((int)SocketError.ConnectionReset);

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            if (_timeout > 0) deadline.CancelAfter(_timeout);
            try
            {
                return await WriteMessageCoreAsync(body, messageType, requestId, deadline.Token, pages).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                _writeFailure = new TimeoutException("Request write timed out.");
                CloseTransport();
                throw _writeFailure;
            }
            catch (OperationCanceledException ex) when (cancellationToken.IsCancellationRequested)
            {
                _writeFailure = ex;
                CloseTransport();
                throw new OperationCanceledException("Request write cancelled.", ex, cancellationToken);
            }
            catch (UaException ex) when (ex.Code == 0x80B80000) { throw; }
            catch (Exception ex) { _writeFailure = ex; CloseTransport(); throw; }
        }

        private async Task<int> WriteMessageCoreAsync(ArraySegment<byte> body, byte[] messageType, uint requestId,
            CancellationToken cancellationToken, ChunkedWriteBuffer? pages)
        {

            if (body.Offset == 24 && _connection.TryWriteUnsecuredMessageHeader(
                body, messageType, requestId, body.Array!.AsSpan(0, 24)))
            {
                await _stream!.WriteAsync(body.Array.AsMemory(0, 24 + body.Count), cancellationToken).ConfigureAwait(false);
                return 24 + body.Count;
            }

            var chunks = pages == null ? _connection.CreateMessageChunks(body, messageType, requestId)
                : _connection.CreateWriteChunks(pages, requestId);
            int total = 0;
            foreach (var chunk in chunks)
            {
                using var wire = chunk.ToBufferLease();
                await _stream!.WriteAsync(wire.Memory, cancellationToken).ConfigureAwait(false);
                total += wire.Length;
            }
            return total;
        }

        private ArraySegment<byte> EncodeRequest<T>(BinaryEncoder encoder, T request, byte[] messageType, bool allowPages = false) where T : IEncodable
        {
            // Reserve the None single-frame prefix up front. Chunked requests just skip it.
            int prefix = _securityPolicy.SecurityMode == MessageSecurityMode.None &&
                !MessageType.Equals(messageType, MessageType.SecureOpen) ? 24 : 0;
            if (prefix != 0) encoder.ReservePrefix(prefix);
            if (allowPages && request is WriteRequest && MessageType.Equals(messageType, MessageType.SecureMessage))
                encoder.EnableWritePages(_connection.SymmetricBodyCapacity, prefix);
            request.Encode(encoder);
            if (encoder.WritePages != null)
            {
                encoder.FlushWritePages();
                return ArraySegment<byte>.Empty;
            }
            return encoder.GetBuffer().Slice(prefix);
        }

        private void CloseTransport()
        {
            _dead = true;
            _running = false;
            try { _receiveCts?.Cancel(); } catch (ObjectDisposedException) { }

            try { _socket?.Shutdown(SocketShutdown.Both); } catch (Exception ex) { _logger.LogDebug(ex, "Socket shutdown (ignored)"); }

            _stream?.Close();
            _stream = null;
            _socket?.Close();
            _socket = null;
        }

        /// <summary>Synchronous disconnect for Dispose paths. Does not wait for the receive loop to exit.</summary>
        internal void Disconnect()
        {
            CloseTransport();
            _receiveTask = null;

            var toCancel = DrainCallbacksUnderSendLockSync();
            foreach (var cb in toCancel)
                cb.TrySetCanceled();
        }

        internal async Task DisconnectAsync()
        {
            CloseTransport();

            var receiveTask = _receiveTask;
            if (receiveTask != null && !receiveTask.IsCompleted)
            {
                try { await receiveTask.ConfigureAwait(false); } catch { }
            }
            _receiveTask = null;

            var toCancel = await DrainCallbacksUnderSendLockAsync().ConfigureAwait(false);
            foreach (var cb in toCancel)
                cb.TrySetCanceled();
        }

        internal async Task RetirePolicyAsync(SecurityPolicy policy)
        {
            await DisconnectAsync().ConfigureAwait(false);
            await _sendLock.WaitAsync().ConfigureAwait(false);
            try { policy.Dispose(); }
            finally { _sendLock.Release(); }
        }

        internal void SimulateReceiveLoopExit()
        {
            _dead = true;
            _running = false;
            var toFault = DrainCallbacksUnderSendLockSync();
            var ex = new SocketException((int)SocketError.ConnectionReset);
            foreach (var cb in toFault)
                cb.TrySetException(ex);
        }

        internal bool IsDead => _dead;

        internal async Task<Acknowledge> SendHelloAsync(string endpointUrl, uint maxMessageSize = 0,
            uint maxChunkCount = 0, CancellationToken cancellationToken = default)
        {
            _connection.SetReceiveLimits(maxMessageSize, maxChunkCount);
            var hello = new Hello
            {
                EndpointUrl = endpointUrl,
                MaxMessageSize = _connection.ReceiveMessageLimit,
                MaxChunkCount = _connection.ReceiveChunkLimit
            };

            var encoder = RentEncoder();
            try
            {
                encoder.ReservePrefix(8);
                hello.Encode(encoder);
                var frame = encoder.GetBuffer();
                "HELF"u8.CopyTo(frame.AsSpan());
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(4, 4), (uint)frame.Count);
                _logger.LogDebug($"Sending Hello: {frame.Count} bytes");
                using var writeCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                if (_timeout > 0) writeCancellation.CancelAfter(_timeout);
                try
                {
                    await _stream!.WriteAsync(frame.AsMemory(), writeCancellation.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    throw new TimeoutException("Hello write operation timed out");
                }
            }
            finally
            {
                ReturnEncoder(encoder);
            }

            using var readDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            if (_timeout > 0) readDeadline.CancelAfter(_timeout);
            Header responseHeader;
            try { responseHeader = await ReadHeaderDirectAsync(readDeadline.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            { throw new TimeoutException("Hello response header read timed out"); }

            _logger.LogDebug($"Received response header: {responseHeader}");

            if ((!responseHeader.IsAcknowledge && !responseHeader.IsError)
                || responseHeader.ChunkType != ChunkType.Single
                || responseHeader.BodySize < 0 || responseHeader.BodySize > 65528
                || (responseHeader.IsAcknowledge && responseHeader.BodySize != 20))
                throw new UaException(0x80800000, "Invalid Hello response header or length.");
            var responseBody = new byte[responseHeader.BodySize];
            var read = 0;
            while (read < responseBody.Length)
            {
                int bytesRead;
                try { bytesRead = await _stream!.ReadAsync(responseBody.AsMemory(read), readDeadline.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                { throw new TimeoutException("Hello response body read timed out"); }
                if (bytesRead == 0) throw new EndOfStreamException("Peer closed during Hello response body.");
                read += bytesRead;
            }

            if (responseHeader.IsAcknowledge)
            {
                var decoder = new BinaryDecoder(responseBody);
                var ack = Acknowledge.Decode(decoder);
                if (ack.ProtocolVersion > hello.ProtocolVersion)
                {
                    CloseTransport();
                    throw new UaException(0x80BE0000, "Unsupported ACK protocol version.");
                }
                _ackProtocolVersion = ack.ProtocolVersion;
                if (ack.SendBufferSize < 8192) throw new UaException(0x80810000, "Invalid server send buffer size.");
                _maxReceivePacketSize = Math.Min(hello.ReceiveBufferSize, ack.SendBufferSize);
                _connection.ApplyAcknowledge(ack, hello.SendBufferSize);
                _logger.LogDebug($"Hello acknowledged: receiveBuffer={ack.ReceiveBufferSize}, sendBuffer={ack.SendBufferSize}, maxMessage={ack.MaxMessageSize}, maxChunks={ack.MaxChunkCount}");
                StartReceiveLoop();
                return ack;
            }

            if (responseHeader.IsError)
            {
                var decoder = new BinaryDecoder(responseBody);
                var error = ErrorMessage.Decode(decoder);
                throw new UaException(error.Error.Value, error.Reason ?? "Unknown error");
            }

            throw new UaException(0x80000000, "Unexpected response to Hello");
        }

        private async Task<Header> ReadHeaderDirectAsync(CancellationToken cancellationToken = default)
        {
            if (_stream == null)
                throw new InvalidOperationException("Socket is not connected");

            var headerBuffer = new byte[8];
            var read = 0;
            while (read < 8)
            {
                var bytesRead = await _stream!.ReadAsync(headerBuffer, read, 8 - read, cancellationToken).ConfigureAwait(false);
                if (bytesRead == 0) throw new EndOfStreamException("Peer closed during Hello response header.");
                read += bytesRead;
            }

            var decoder = new BinaryDecoder(headerBuffer);
            return Header.Decode(decoder);
        }

        internal async Task<OpenSecureChannelResult> OpenSecureChannelAsync(OpenSecureChannelParameters parameters,
            CancellationToken cancellationToken = default, RequestHeader? requestHeader = null)
        {
            var request = new OpenSecureChannelRequest
            {
                RequestHeader = requestHeader ?? new RequestHeader(),
                Parameters = parameters
            };

            _logger.LogDebug("Sending OpenSecureChannel request...");

            var response = await SendRequestAsync(request, MessageType.SecureOpen, cancellationToken);

            _logger.LogDebug($"Received OpenSecureChannel response: {response.Length} bytes");

            var decoder = new BinaryDecoder(response);
            var result = OpenSecureChannelResponse.Decode(decoder);

            result.ResponseHeader.ServiceResult.Check();
            var token = result.Parameters.SecurityToken;
            if (result.Parameters.ServerProtocolVersion != _ackProtocolVersion)
            {
                CloseTransport();
                throw new UaException(0x80BE0000, "OPN and ACK protocol versions differ.");
            }
            if (token.ChannelId == 0 || token.ChannelId != _openChannelId || token.TokenId == 0 || token.RevisedLifetime == 0)
            {
                CloseTransport();
                throw new UaException(0x80870000, "Invalid secure channel token.");
            }
            if (_securityPolicy.NonceLength > 0 && (result.Parameters.ServerNonce?.Length != _securityPolicy.NonceLength
                || result.Parameters.ServerNonce.AsSpan().SequenceEqual(_connection.RemoteNonce)))
            {
                CloseTransport();
                throw new UaException(0x80240000, "Invalid or repeated secure channel nonce.");
            }

            // Install the token under the send lock (taken only after the response arrived, so
            // the round trip never blocks other requests). Every chunk is encoded under this lock,
            // so no concurrent send can pair the old TokenId with the new key or race the revolve.
            if (!await _sendLock.WaitAsync(_timeout > 0 ? _timeout : Timeout.Infinite, cancellationToken).ConfigureAwait(false))
                throw new TimeoutException("Timed out waiting for send lock");
            try
            {
                if (parameters.RequestType == SecurityTokenRequestType.Renew)
                    _connection.InstallRenewedToken(result.Parameters.SecurityToken, parameters.ClientNonce, result.Parameters.ServerNonce);
                else
                    _connection.SetChannel(result.Parameters.SecurityToken, parameters.RequestType, parameters.ClientNonce, result.Parameters.ServerNonce);
            }
            finally
            {
                _sendLock.Release();
            }

            _revisedChannelLifetime = result.Parameters.SecurityToken.RevisedLifetime;

            _logger.LogDebug($"Channel Token RevisedLifetime: {_revisedChannelLifetime}ms");

            return result.Parameters;
        }

        private static uint NextId(ref uint counter)
        {
            var id = Interlocked.Increment(ref counter);
            return id == 0 ? Interlocked.Increment(ref counter) : id;
        }

        private void StartReceiveLoop()
        {
            if (_receiveTask != null) return;

            _running = true;
            _dead = false;
            _receiveCts = new CancellationTokenSource();

            _receiveTask = ReceiveLoopAsync(_receiveCts.Token);
        }

        // Keep the existing request table and timeout semantics. Only a typed Read
        // can consume segments. Other services still receive a contiguous byte[].
        internal sealed class ReadCompletion() : TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously), IDisposable
        {
            private MessageChunk[]? _parts;

            internal void Deliver(MessageChunk[] parts)
            {
                // Cancellation may have disposed the waiter after we removed it
                // from the request table. The empty array marks that terminal state.
                if (Interlocked.CompareExchange(ref _parts, parts, null) != null)
                    Release(parts);
                TrySetResult(Array.Empty<byte>());
            }

            internal BinaryDecoder Decoder(byte[] body)
            {
                var parts = _parts;
                if (parts == null) return new BinaryDecoder(body);
                var segments = new ArraySegment<byte>[parts.Length];
                for (int i = 0; i < parts.Length; i++) segments[i] = parts[i].Body;
                return new BinaryDecoder(segments);
            }

            private static void Release(MessageChunk[] parts)
            {
                foreach (var part in parts) part.ReleaseBody();
            }

            public void Dispose()
            {
                var parts = Interlocked.Exchange(ref _parts, Array.Empty<MessageChunk>());
                if (parts != null) Release(parts);
            }
        }

        private bool TryTakeReadChunks(uint id, IReadOnlyList<MessageChunk> parts)
        {
            if (!_callbacks.TryGetValue(id, out var pending) || pending is not ReadCompletion read) return false;
            var owned = parts.ToArray();
            if (!_callbacks.TryRemove(new KeyValuePair<uint, TaskCompletionSource<byte[]>>(id, read))) return false;
            read.Deliver(owned);
            return true;
        }

        internal async Task<byte[]> SendRequestAsync<T>(T request, byte[]? messageType = null, CancellationToken cancellationToken = default,
            ReadCompletion? readCompletion = null) where T : IEncodable
        {
            cancellationToken.ThrowIfCancellationRequested();
            messageType ??= MessageType.SecureMessage;

            var encoder = RentEncoder();
            ArraySegment<byte> bodySegment;
            try { bodySegment = EncodeRequest(encoder, request, messageType, allowPages: true); }
            catch { ReturnEncoder(encoder); throw; }

            bool debugEnabled;
            try
            {
                debugEnabled = _logger.IsEnabled(LogLevel.Debug);
                if (debugEnabled) _logger.LogDebug($"Request {typeof(T).Name}: {encoder.WritePages?.Length ?? bodySegment.Count} encoded bytes");
            }
            catch { ReturnEncoder(encoder); throw; }

            var requestId = NextId(ref _requestId);
            // RunContinuationsAsynchronously is the safe default for a public SDK: the receive
            // loop calls TrySetResult, and we cannot assume the awaiter's continuation (which may
            // chain into user code via subscriptions, callbacks, etc.) is trivial or lock-free.
            // Inline continuation (TaskCreationOptions.None) is faster — ~10-30μs saved per
            // request by skipping a ThreadPool dispatch — but risks stack dives, reentrancy, and
            // deadlocks if any future feature runs non-trivial code on the completion path.
            // TinyUa targets broad reuse, so we prefer stability over microsecond-level latency
            // and stay consistent with SendEncodedBodyAsync below.
            var tcs = readCompletion ?? new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

            try
            {
                if (!await _sendLock.WaitAsync(_timeout > 0 ? _timeout : Timeout.Infinite, cancellationToken).ConfigureAwait(false))
                    throw new TimeoutException("Timed out waiting for send lock");
            }
            catch
            {
                ReturnEncoder(encoder);
                throw;
            }
            try
            {
                if (_stream == null)
                    throw new InvalidOperationException("Socket is not connected");

                if (debugEnabled)
                    _logger.LogDebug($"Connection state: ChannelId={_connection.SecurityToken.ChannelId}, TokenId={_connection.SecurityToken.TokenId}");

                // Install the correlation before writing: a local server can answer before the
                // asynchronous send operation resumes.
                _callbacks[requestId] = tcs;
                var messageLength = await WriteMessageAsync(bodySegment, messageType, (uint)requestId, cancellationToken, encoder.WritePages)
                    .ConfigureAwait(false);

                if (debugEnabled)
                    _logger.LogDebug($"Sending request {requestId}: {messageLength} bytes");

                if (MessageType.Equals(messageType, MessageType.SecureMessage)) MarkRequestSent();
            }
            catch
            {
                _callbacks.TryRemove(requestId, out _);
                tcs.TrySetCanceled();
                throw;
            }
            finally
            {
                _sendLock.Release();
                ReturnEncoder(encoder);
            }

            try
            {
                return await WaitWithTimeoutAsync(tcs.Task,
                    $"Request {requestId} response timed out", cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                RetireRequest(requestId);
                _logger.LogWarning($"Request {requestId} TIMED OUT — IsAlive={IsAlive}, pending callbacks={_callbacks.Count}");
                throw;
            }
            catch (OperationCanceledException)
            {
                RetireRequest(requestId);
                throw;
            }
        }

        private async Task<T> WaitWithTimeoutAsync<T>(Task<T> task, string errorMessage,
            CancellationToken cancellationToken)
        {
            if (_timeout <= 0)
                return await task.WaitAsync(cancellationToken).ConfigureAwait(false);

            try
            {
                return await task.WaitAsync(TimeSpan.FromMilliseconds(_timeout), cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                throw new TimeoutException(errorMessage);
            }
        }

        /// <summary>
        /// Sends a request without awaiting the response. Completion contract: if this method
        /// throws synchronously, neither callback fires; if it returns, exactly one of
        /// <paramref name="callback"/> (response received) or <paramref name="onError"/>
        /// (request faulted/cancelled, e.g. on disconnect) eventually fires.
        /// </summary>
        internal async Task SendRequestNoWait<T>(T request, Func<byte[], Task>? callback = null, byte[]? messageType = null, Action<Exception>? onError = null, TimeSpan? responseTimeout = null) where T : IEncodable
        {
            messageType ??= MessageType.SecureMessage;

            var enc = RentEncoder();
            ArraySegment<byte> bodySegment;
            try { bodySegment = EncodeRequest(enc, request, messageType); }
            catch { ReturnEncoder(enc); throw; }

            var requestId = NextId(ref _requestId);
            var tcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

            // WaitAsync(TimeSpan) returns false on timeout instead of throwing. Ignoring it would
            // let us send without the lock AND over-release the semaphore in finally, permanently
            // breaking send mutual exclusion.
            bool acquired;
            try { acquired = await _sendLock.WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false); }
            catch { ReturnEncoder(enc); throw; }
            if (!acquired)
            {
                ReturnEncoder(enc);
                throw new TimeoutException("Timed out waiting for send lock");
            }
            bool registered = false;
            try
            {
                if (_stream == null)
                    throw new InvalidOperationException("Socket is not connected");

                if (callback != null || onError != null)
                {
                    _responseHandlers[requestId] = callback ?? (_ => Task.CompletedTask);
                    _callbacks[requestId] = tcs;
                    registered = true;
                }
                else if (MessageType.Equals(messageType, MessageType.SecureMessage))
                    RetireRequest(requestId, sentWithoutCallback: true);

                await WriteMessageAsync(bodySegment, messageType, (uint)requestId).ConfigureAwait(false);
                if (MessageType.Equals(messageType, MessageType.SecureMessage)) MarkRequestSent();
            }
            catch (Exception)
            {
                if (!registered || _callbacks.TryRemove(requestId, out _))
                {
                    _responseHandlers.TryRemove(requestId, out _);
                    throw;
                }
                // The receiver or disconnect already owns completion. Let the watcher report
                // that outcome exactly once, even if the send continuation observes a failure.
            }
            finally
            {
                _sendLock.Release();
                ReturnEncoder(enc);
            }

            // Hook the watcher only after a successful send, so a synchronous failure above never
            // races a callback. A response that already arrived just completes the awaited task.
            if (callback != null || onError != null)
            {
                InvokeCallbackAsync(tcs.Task, callback, onError, responseTimeout, (uint)requestId).Forget(_logger, nameof(InvokeCallbackAsync));
            }
        }

        private async Task InvokeCallbackAsync(Task<byte[]> task, Func<byte[], Task>? callback, Action<Exception>? onError, TimeSpan? responseTimeout, uint requestId)
        {
            try
            {
                try
                {
                    if (responseTimeout is { } timeout) await task.WaitAsync(timeout).ConfigureAwait(false);
                    else await task.ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    if (RetireRequest(requestId)) throw;
                    // Receive or disconnect already owns completion. Observe that outcome,
                    // including a disconnect fault racing the response deadline.
                    await task.ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                _responseHandlers.TryRemove(requestId, out _);
                try { onError?.Invoke(ex); }
                catch (Exception callbackError) { _logger.LogError(callbackError, "Request error callback failed"); }
                return;
            }

            try
            {
                if (_startedHandlers.TryRemove(requestId, out var started))
                    await started.ConfigureAwait(false);
            }
            catch (Exception ex) { _logger.LogError(ex, "Request response callback failed"); }
        }
        internal async Task<TResponse> SendRequestAsync<TRequest, TResponse>(TRequest request, byte[]? messageType = null)
            where TRequest : IEncodable
            where TResponse : IDecodable<TResponse>
        {
            var body = await SendRequestAsync(request, messageType);
            var decoder = new BinaryDecoder(body);
            return TResponse.Decode(decoder);
        }

        internal async Task<byte[]> SendEncodedBodyAsync(byte[] encodedBody, byte[]? messageType = null)
        {
            messageType ??= MessageType.SecureMessage;

            var requestId = NextId(ref _requestId);
            var tcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

            if (!await _sendLock.WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false))
                throw new TimeoutException("Timed out waiting for send lock");
            try
            {
                _callbacks[requestId] = tcs;

                await WriteMessageAsync(new ArraySegment<byte>(encodedBody), messageType, (uint)requestId)
                    .ConfigureAwait(false);
                MarkRequestSent();
            }
            catch
            {
                _callbacks.TryRemove(requestId, out _);
                tcs.TrySetCanceled();
                throw;
            }
            finally
            {
                _sendLock.Release();
            }

            try
            {
                return await tcs.Task.WithTimeout(_timeout, $"Request {requestId} response timed out").ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                RetireRequest(requestId);
                _logger.LogWarning($"Request {requestId} TIMED OUT — IsAlive={IsAlive}, pending callbacks={_callbacks.Count}");
                throw;
            }
        }

        private async Task ReceiveLoopAsync(CancellationToken ct)
        {
            _logger.LogDebug("Receive loop started (buffered)");
            Exception? exitException = null;

            // A single pooled buffer holds all bytes read but not yet parsed. One ReadAsync
            // pulls as much data as the kernel has ready (commonly several messages at once),
            // and we drain every complete message from the buffer before asking for more.
            // This replaces the previous pattern of one ReadAsync per header (8B), one per
            // channel id (4B) and one per body — at least three syscalls per message — with
            // a single buffered read, while keeping the zero-external-dependency story intact
            // (System.IO.Pipelines is not part of the net8.0 NETCore.App shared framework).
            const int normalReceiveBufferSize = 8192;
            const int maxRetainedReceiveBufferSize = 256 * 1024;
            byte[] buf = BufferLease.RentSharedArray(normalReceiveBufferSize);
            int len = 0;   // count of valid bytes in buf
            int pos = 0;   // parse cursor; bytes [0, pos) are already consumed
            long partialStarted = 0;

            try
            {
                var debugEnabled = _logger.IsEnabled(LogLevel.Debug);

                while (_running && !ct.IsCancellationRequested)
                {
                    // Compact already-parsed bytes out of the front so the next read has room
                    // in the tail. Array.Copy is documented to behave correctly when source
                    // and destination overlap.
                    if (pos > 0)
                    {
                        if (pos < len)
                            Array.Copy(buf, pos, buf, 0, len - pos);
                        len -= pos;
                        pos = 0;
                    }

                    // A single large but valid frame may grow the connection ring into the LOH.
                    // Once it has been fully consumed, return to the normal steady-state size so
                    // one historical response cannot inflate this connection indefinitely.
                    if (len == 0 && buf.Length > maxRetainedReceiveBufferSize)
                    {
                        BufferLease.ReturnSharedArray(buf);
                        buf = BufferLease.RentSharedArray(normalReceiveBufferSize);
                    }

                    // Pull more data from the socket whenever there is room.
                    if (len < buf.Length)
                    {
                        int n;
                        try
                        {
                            // Bound total assembly time, not time since the latest byte.
                            // Idle sessions with no partial frame have no receive deadline.
                            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                            if (len > 0)
                            {
                                var remaining = 60000 - (Environment.TickCount64 - partialStarted);
                                if (remaining <= 0) throw new TimeoutException("Partial frame assembly timed out.");
                                deadline.CancelAfter(TimeSpan.FromMilliseconds(remaining));
                            }
                            n = await _stream!.ReadAsync(buf.AsMemory(len, buf.Length - len), deadline.Token)
                                .ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (ct.IsCancellationRequested)
                        {
                            _logger.LogDebug("Receive loop cancelled");
                            break;
                        }
                        catch (OperationCanceledException)
                        {
                            throw new TimeoutException("Partial frame assembly timed out.");
                        }

                        if (n == 0)
                        {
                            // Remote end sent FIN. Any trailing bytes are an incomplete message.
                            if (len > 0)
                                _logger.LogWarning($"Receive loop: stream closed by remote (FIN received) with {len} bytes trailing");
                            else
                                _logger.LogWarning("Receive loop: stream closed by remote (FIN received)");
                            break;
                        }

                        len += n;
                    }

                    // Drain every complete message currently buffered. TryParseMessage returns
                    // false (leaving pos untouched) when only a partial message remains.
                    while (TryParseMessage(buf, pos, len, out int msgLen, out var header, out ArraySegment<byte> body))
                    {
                        if (debugEnabled)
                        {
                            _logger.LogDebug($"Received header: {header}");
                            _logger.LogDebug($"Received body: {body.Count} bytes");
                        }

                        object? message;
                        try
                        {
                            message = _connection.ReceiveFromHeaderAndBody(header!, body);
                            if (header!.IsSecureOpen) _openChannelId = header.ChannelId;
                        }
                        catch (System.Security.Cryptography.CryptographicException ex)
                        {
                            _logger.LogWarning(ex, "Message security validation failed.");
                            throw new UaException(0x80130000, "Message security validation failed.");
                        }
                        catch (Exception ex)
                        {
                            _logger.LogWarning(ex, $"Receive loop: message parsing failed (header={header}), closing channel");

                            // A failed authentication/framing check invalidates this channel.
                            // Encrypted bytes cannot be used to infer a trustworthy request ID.
                            throw;
                        }

                        if (debugEnabled)
                            _logger.LogDebug($"Parsed message: {message?.GetType().Name ?? "null"}");

                        if (message is Message msg)
                        {
                            if (debugEnabled)
                                _logger.LogDebug($"Message RequestId: {msg.RequestId}");

                            if (_callbacks.TryRemove(msg.RequestId, out var tcs))
                            {
                                // Invoke the dispatch entry points in wire order. Only awaiters
                                // run asynchronously; the receive loop never waits on user work.
                                if (_responseHandlers.TryRemove(msg.RequestId, out var handler))
                                {
                                    try { _startedHandlers[msg.RequestId] = handler(msg.Body); }
                                    catch (Exception ex) { _startedHandlers[msg.RequestId] = Task.FromException(ex); }
                                }
                                tcs.TrySetResult(msg.Body);
                            }
                            else CheckLateResponse(msg.RequestId);
                        }
                        else if (message is AbortedMessage abort)
                        {
                            if (_callbacks.TryRemove(abort.RequestId, out var pending))
                            {
                                _responseHandlers.TryRemove(abort.RequestId, out _);
                                pending.TrySetException(new UaException(abort.Status.Value,
                                    $"Request {abort.RequestId} aborted: {abort.Reason}"));
                            }
                            else CheckLateResponse(abort.RequestId);
                        }
                        else if (message is ErrorMessage err)
                        {
                            _logger.LogWarning($"Error message received: StatusCode=0x{err.Error.Value:X8}, Reason={err.Reason}");

                            throw new UaException(err.Error.Value,
                                $"Server ErrorMessage: Code=0x{err.Error.Value:X8}, Reason={err.Reason ?? "(null)"}");
                        }

                        pos += msgLen;
                        partialStarted = 0;
                    }
                    if (len > pos && partialStarted == 0) partialStarted = Environment.TickCount64;

                    // If the buffer is full but we still couldn't parse a complete message,
                    // grow it so the next read can accommodate the rest of the partial message.
                    if (pos == 0 && len == buf.Length)
                    {
                        var grown = BufferLease.RentSharedArray(buf.Length * 2);
                        Buffer.BlockCopy(buf, 0, grown, 0, len);
                        BufferLease.ReturnSharedArray(buf);
                        buf = grown;
                    }
                }
            }
            catch (Exception ex)
            {
                exitException = ex;
                _logger.LogWarning(ex, "Receive loop exiting due to exception — socket is now dead");
            }
            finally
            {
                _connection.Close();
                BufferLease.ReturnSharedArray(buf);

                var unexpectedExit = _running || _writeFailure != null;
                exitException ??= _writeFailure;

                _running = false;
                _dead = true;
                CloseTransport();

                var toFault = await DrainCallbacksUnderSendLockAsync().ConfigureAwait(false);
                if (toFault.Count > 0)
                {
                    var faultEx = exitException ?? new SocketException((int)SocketError.ConnectionReset);
                    foreach (var cb in toFault)
                        cb.TrySetException(faultEx);
                    _logger.LogWarning($"Receive loop exited — faulted {toFault.Count} pending callbacks");
                }

                if (unexpectedExit)
                {
                    var lostEx = exitException ?? new SocketException((int)SocketError.ConnectionReset);
                    try { ConnectionLost?.Invoke(lostEx); }
                    catch (Exception evEx) { _logger.LogError(evEx, "ConnectionLost event handler threw"); }
                }
                _receiveCts?.Dispose();
            }
        }

        /// <summary>
        /// Attempts to parse one complete message from the front of the receive buffer
        /// <paramref name="buf"/> starting at offset <paramref name="pos"/> (with <paramref name="len"/>
        /// valid bytes total). On success, returns the decoded <see cref="Header"/>, a freshly
        /// borrowed body segment and the total number of bytes consumed in
        /// <paramref name="msgLen"/>. Returns false (without modifying the caller's cursor) when
        /// the buffer does not yet hold a full message, so the caller can request more data from
        /// the socket.
        /// </summary>
        private bool TryParseMessage(byte[] buf, int pos, int len,
            out int msgLen, out Header? header, out ArraySegment<byte> body)
        {
            msgLen = 0;
            header = null;
            body = default;

            int available = len - pos;
            if (available < 8)
                return false;

            // Header field: PacketSize is the little-endian uint32 at offset 4 from the frame start.
            uint packetSize = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(pos + 4, 4));

            // Guard against malformed/adversarial sizes BEFORE the "need more data" check, so a
            // bad frame is rejected immediately rather than forcing the buffer to grow unbounded.
            const int MaxPacketSize = 8 + 4 + 16 * 1024 * 1024; // header + channelId + 16 MiB body
            if (packetSize < 8 || packetSize > MaxPacketSize || packetSize > _maxReceivePacketSize)
                throw new InvalidOperationException($"Invalid PacketSize: {packetSize}");

            // Wait until the entire message (header + channel id + body) is buffered.
            if (available < packetSize)
                return false;

            var msgType = ResolveMessageType(buf[pos], buf[pos + 1], buf[pos + 2]);
            byte chunkType = buf[pos + 3];
            bool isSecure = MessageType.Equals(msgType, MessageType.SecureMessage)
                         || MessageType.Equals(msgType, MessageType.SecureOpen)
                         || MessageType.Equals(msgType, MessageType.SecureClose);

            int bodySize = (int)packetSize - 8;
            long offset = 8;
            uint channelId = 0;
            if (isSecure)
            {
                if (packetSize < 12)
                    throw new InvalidOperationException($"Invalid PacketSize for secure message: {packetSize} (minimum 12)");
                bodySize -= 4; // the 4-byte channel id is not part of BodySize
                channelId = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(pos + 8, 4));
                offset = 12;
            }

            const int MaxBodySize = 16 * 1024 * 1024;
            if (bodySize < 0 || bodySize > MaxBodySize)
                throw new InvalidOperationException($"Invalid BodySize: {bodySize}");

            header = new Header
            {
                MessageType = msgType,
                ChunkType = chunkType,
                PacketSize = packetSize,
                BodySize = bodySize,
                ChannelId = channelId
            };

            body = new ArraySegment<byte>(buf, pos + (int)offset, bodySize);

            msgLen = (int)packetSize;
            return true;
        }

        private static byte[] ResolveMessageType(byte first, byte second, byte third)
        {
            // All normal OPC UA TCP message types are shared immutable three-byte constants.
            // Reusing them removes one allocation from every received frame.
            if (first == (byte)'M' && second == (byte)'S' && third == (byte)'G') return MessageType.SecureMessage;
            if (first == (byte)'O' && second == (byte)'P' && third == (byte)'N') return MessageType.SecureOpen;
            if (first == (byte)'C' && second == (byte)'L' && third == (byte)'O') return MessageType.SecureClose;
            if (first == (byte)'H' && second == (byte)'E' && third == (byte)'L') return MessageType.Hello;
            if (first == (byte)'A' && second == (byte)'C' && third == (byte)'K') return MessageType.Acknowledge;
            if (first == (byte)'E' && second == (byte)'R' && third == (byte)'R') return MessageType.Error;
            if (first == (byte)'I' && second == (byte)'N' && third == (byte)'V') return MessageType.Invalid;
            return new[] { first, second, third };
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            Disconnect();
            // SemaphoreSlim has no native handle unless AvailableWaitHandle is used. Leave it
            // to GC: asynchronous send/fault continuations may still release it after Dispose.
            // Cancelled ReadAsync is awaited by the receive loop before returning its buffer.
        }
    }
}
