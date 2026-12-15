using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using TinyUa.Client.Security;
using TinyUa.Client.Services;
using TinyUa.Core;
using TinyUa.Core.Logging;
using TinyUa.Core.Security;
using TinyUa.Core.Security.Certificates;
using TinyUa.Core.Types;
using TinyUa.Transport;

namespace TinyUa.Client.Connection
{
    /// <summary>
    /// Executes the full connect handshake against a server: endpoint discovery and selection,
    /// certificate resolution, security policy setup, Hello, OpenSecureChannel, CreateSession,
    /// and ActivateSession. Owns no lifecycle state — <see cref="UaClient"/> drives it and
    /// reacts to the outcome.
    /// </summary>
    internal sealed class ConnectionOrchestrator
    {
        private readonly UaConnection _connection;
        private readonly UaClientOptions _options;
        private readonly ILogger _logger;

        internal ConnectionOrchestrator(UaConnection connection, UaClientOptions options, ILogger logger)
        {
            _connection = connection;
            _options = options;
            _logger = logger;
        }

        // Sending unchanged credentials again after an explicit rejection can lock
        // the account. Apply the same rule to initial login and session reactivation.
        internal static bool IsTerminalHandshakeFailure(Exception error) => error is
            CryptographicException or ArgumentException { ParamName: "policyUri" or "mode" } or
            UaException { Code:
                >= 0x80120000 and <= 0x80210000 or // certificate, security checks, access and identity
                0x80240000 or 0x810D0000 or 0x81140000 or // nonce and chain
                0x80540000 or 0x80550000 or 0x80570000 or 0x80580000 or // mode, policy and signatures
                0x80BE0000 or 0x80830000 }; // protocol version and endpoint URL

        /// <summary>
        /// Runs the handshake. On return the connection has an activated session; on failure the
        /// underlying transport may be in any state and the caller is expected to clean up.
        /// </summary>
        internal async Task ConnectAsync(string endpointUrl, CancellationToken cancellationToken = default)
        {
            var effectiveUrl = await OpenTransportAsync(endpointUrl, cancellationToken).ConfigureAwait(false);
            var security = _options.Security;
            var policy = _connection.SecurityPolicy;
            var userTokenPolicyId = _connection.UserTokenPolicyId;
            _logger.LogDebug("Connect stage: CreateSession");
            var createResponse = await _connection.CreateSessionAsync(effectiveUrl, _options.ApplicationName,
                _options.ApplicationUri, _options.ProductUri, (uint)_options.SessionTimeout, cancellationToken).ConfigureAwait(false);

            SecurityDebugLogger.LogStage("Connect.CreateSession",
                ("sessionId", createResponse.SessionId),
                ("serverNonceLen", createResponse.ServerNonce?.Length ?? -1),
                ("serverCertLen", createResponse.ServerCertificate?.Length ?? -1),
                ("serverSignatureAlg", createResponse.ServerSignature?.Algorithm),
                ("endpointsCount", createResponse.ServerEndpoints?.Length ?? 0));

            _logger.LogDebug("Connect stage: user identity policy");
            var identity = UserIdentityFactory.Build(security.UserIdentity, createResponse, policy, userTokenPolicyId, effectiveUrl);
            _connection.UserTokenPolicyId = identity.PolicyId;
            _logger.LogDebug($"Activating session: identity={identity.TokenType}, policyId={identity.PolicyId}, tokenSecurityPolicy={identity.SecurityPolicyUri}");
            _logger.LogDebug("Connect stage: ActivateSession");
            await _connection.ActivateSessionAsync(identity, cancellationToken).ConfigureAwait(false);
        }

        internal async Task<string> OpenTransportAsync(string endpointUrl, CancellationToken cancellationToken)
        {
            var uri = new Uri(endpointUrl);
            var host = uri.DnsSafeHost;
            var port = ReconnectEngine.ResolvePort(uri);

            var security = _options.Security;
            var isSecure = SecurityPolicyFactory.IsSecurePolicy(security.Policy);
            _logger.LogDebug("Connect stage: client certificate");

            X509Certificate2? localCert = null;
            X509Certificate2? remoteCert = null;
            try
            {
                var identity = new ServerIdentity(security, endpointUrl, _logger);
                EndpointDescription[]? endpoints = null;
                if (isSecure)
                {
                    localCert = _connection.GetClientCertificate(_options);
                    var certUri = ClientCertificateProvider.GetUriFromCertificate(localCert)
                        ?? throw new UaException(0x80170000, "Client certificate has no ApplicationUri.");

                    // Sync ApplicationUri to the loaded certificate's URI SAN — the server rejects an
                    // ActivateSession whose ApplicationUri differs from the certificate. The write
                    // targets the client's private options snapshot, not the caller's object.
                    if (_options.ApplicationUri != certUri)
                    {
                        _logger.LogDebug($"Syncing ApplicationUri to cert URI: {certUri}");
                        _options.ApplicationUri = certUri;
                    }

                    _logger.LogDebug($"Client certificate: {(localCert?.Thumbprint ?? "null")}");
                }

                var resolvedMode = security.Mode;
                string? userTokenPolicyId = null;
                EndpointDescription? selected = null;

                if (isSecure && security.AutoDiscoverServerCertificate)
                {
                    _logger.LogDebug("Connect stage: endpoint discovery");
                    _logger.LogDebug("Discovering server endpoints via GetEndpoints (None policy)...");
                    endpoints = await DiscoverEndpointsAsync(host, port, endpointUrl, cancellationToken).ConfigureAwait(false);
                    SecurityDebugLogger.LogStage("Connect.GetEndpoints",
                        ("endpointCount", endpoints?.Length ?? 0),
                        ("requestedPolicy", security.Policy),
                        ("requestedMode", security.Mode));
                    selected = SelectEndpoint(endpoints, security.Policy, security.Mode);
                    if (selected == null)
                    {
                        var hasPolicy = endpoints?.Any(e => e.SecurityPolicyUri == SecurityPolicyFactory.NormalizePolicyUri(security.Policy)) == true;
                        throw new UaException(hasPolicy ? 0x80540000u : 0x80550000u,
                            $"No server endpoint matches policy '{security.Policy}' with mode '{security.Mode}'.");
                    }

                    remoteCert = selected.ServerCertificateObject;
                    resolvedMode = selected.SecurityMode;
                    SecurityDebugLogger.LogStage("Connect.SelectEndpoint",
                        ("endpointUrl", selected.EndpointUrl),
                        ("securityMode", resolvedMode),
                        ("securityPolicyUri", selected.SecurityPolicyUri),
                        ("serverCertThumbprint", remoteCert?.Thumbprint),
                        ("securityLevel", selected.SecurityLevel));

                    // All identity types, including Anonymous, use the server's advertised PolicyId.
                    if (selected.UserIdentityTokens != null)
                    {
                        var tokenPolicy = selected.UserIdentityTokens
                            .FirstOrDefault(t => t.TokenType == security.UserIdentity.Type);
                        userTokenPolicyId = tokenPolicy?.PolicyId;
                    }
                }

                _connection.UserTokenPolicyId = userTokenPolicyId;

                if (isSecure && !security.AutoDiscoverServerCertificate)
                {
                    if (string.IsNullOrEmpty(security.ServerCertificatePath))
                        throw new InvalidOperationException("ServerCertificatePath is required when certificate discovery is disabled.");
                    remoteCert = CertificateLoader.LoadCertificate(security.ServerCertificatePath);
                }
                if (isSecure)
                    identity.Bind(endpoints, selected, selected?.ServerCertificate ?? remoteCert?.RawData
                        ?? throw new UaException(0x80120000, "Server certificate missing."));
                _connection.ServerIdentity = identity;

                var policy = SecurityPolicyFactory.Create(security.Policy, localCert, remoteCert, resolvedMode);
                _connection.SetSecurityPolicy(policy);

                // Use discovered endpoint URL if available, otherwise user-provided
                var effectiveUrl = selected?.EndpointUrl ?? endpointUrl;

                _logger.LogDebug("Connect stage: TCP");
                await _connection.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
                _logger.LogDebug("Connect stage: Hello");
                await _connection.SendHelloAsync(effectiveUrl, _options.MaxMessageSize, cancellationToken).ConfigureAwait(false);

                var clientNonce = new byte[policy.NonceLength];
                if (clientNonce.Length > 0)
                    RandomNumberGenerator.Fill(clientNonce);

                _logger.LogDebug("Connect stage: OpenSecureChannel");
                await _connection.OpenSecureChannelAsync(new OpenSecureChannelParameters
                {
                    RequestType = SecurityTokenRequestType.Issue,
                    SecurityMode = resolvedMode,
                    ClientNonce = clientNonce.Length > 0 ? clientNonce : null,
                    RequestedLifetime = _options.ChannelLifetime
                }, cancellationToken).ConfigureAwait(false);

                return effectiveUrl;
            }
            finally { remoteCert?.Dispose(); }
        }

        private async Task<EndpointDescription[]?> DiscoverEndpointsAsync(
            string host, int port, string endpointUrl, CancellationToken cancellationToken)
        {
            using var discovery = new UaConnection((int)_options.Timeout, _logger);
            await discovery.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
            try
            {
                await discovery.SendHelloAsync(endpointUrl, _options.MaxMessageSize, cancellationToken).ConfigureAwait(false);
                await discovery.OpenSecureChannelAsync(new OpenSecureChannelParameters
                {
                    RequestType = SecurityTokenRequestType.Issue,
                    SecurityMode = MessageSecurityMode.None,
                    ClientNonce = null,
                    RequestedLifetime = 60000
                }, cancellationToken).ConfigureAwait(false);

                return await discovery.GetEndpointsAsync(endpointUrl, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                // Politely close the short-lived discovery channel before dropping the socket, so
                // the server doesn't keep it half-open until its own timeout.
                try
                {
                    if (!cancellationToken.IsCancellationRequested)
                        await discovery.CloseSecureChannelAsync().ConfigureAwait(false);
                }
                finally
                {
                    await discovery.DisconnectAsync().ConfigureAwait(false);
                }
            }
        }

        /// <summary>
        /// Picks the highest-security-level endpoint matching both policy and mode.
        /// </summary>
        internal static EndpointDescription? SelectEndpoint(
            EndpointDescription[]? endpoints, string policyName, MessageSecurityMode mode)
        {
            if (endpoints == null || endpoints.Length == 0)
                return null;

            var policyUri = SecurityPolicyFactory.NormalizePolicyUri(policyName);
            EndpointDescription? bestExact = null;
            foreach (var ep in endpoints)
            {
                if (ep.SecurityPolicyUri == null
                    || !string.Equals(ep.SecurityPolicyUri, policyUri, StringComparison.Ordinal))
                    continue;

                if (ep.SecurityMode == mode
                    && (bestExact == null || ep.SecurityLevel > bestExact.SecurityLevel))
                    bestExact = ep;
            }

            return bestExact;
        }
    }
}
