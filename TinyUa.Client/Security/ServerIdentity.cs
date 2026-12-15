using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TinyUa.Client.Connection;
using TinyUa.Client.Services;
using TinyUa.Core.Logging;
using TinyUa.Core.Security;
using TinyUa.Core.Security.Certificates;
using TinyUa.Core.Types;

namespace TinyUa.Client.Security;

internal sealed class ServerIdentity(SecurityOptions options, string endpointUrl, ILogger logger)
{
    private readonly string _host = new Uri(endpointUrl).DnsSafeHost;
    private EndpointDescription[]? _discovered;
    private EndpointDescription? _selected;
    private byte[]? _certificate;
    private string? _applicationUri;

    internal void Bind(EndpointDescription[]? discovered, EndpointDescription? selected, byte[] certificate)
    {
        _discovered = discovered;
        _selected = selected;
        _certificate = certificate;
        _applicationUri = selected?.ServerDescription?.ApplicationUri;
        ValidateCertificate();
    }

    internal void ValidateCertificate()
    {
        if (_certificate == null) return;
        var supplied = CertificateValidator.ParseChain(_certificate);
        var trusted = new X509Certificate2Collection();
        try
        {
            var leaf = supplied[0];
            if (!leaf.MatchesHostname(_host, allowWildcards: false, allowCommonName: false))
            {
                logger.LogWarning("Server certificate SAN does not match the connection hostname.");
                if (!options.AllowServerHostNameMismatch)
                    throw new UaException(0x80160000, "Server certificate hostname mismatch.");
            }
            var uri = ClientCertificateProvider.GetUriFromCertificate(leaf);
            if (string.IsNullOrEmpty(uri) || _applicationUri != null && uri != _applicationUri)
                throw new UaException(0x80170000, "Server certificate application URI mismatch.");
            _applicationUri = uri;

            foreach (var path in options.TrustedCertificatePaths) trusted.Add(CertificateLoader.LoadCertificate(path));
            foreach (var path in options.IssuerCertificatePaths) supplied.Add(CertificateLoader.LoadCertificate(path));
            if (!options.AutoDiscoverServerCertificate && !string.IsNullOrEmpty(options.ServerCertificatePath))
            {
                var pin = CertificateLoader.LoadCertificate(options.ServerCertificatePath);
                trusted.Add(pin);
                if (!pin.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span))
                    throw new UaException(0x801A0000, "Configured server certificate changed.");
            }
            if (options.AutoAcceptServerCertificate) logger.LogWarning("AutoAcceptServerCertificate is ignored. Explicit server trust is required.");
            if (!options.CheckCertificateRevocation) logger.LogWarning("Server certificate revocation checking explicitly disabled.");
            CertificateValidator.ValidateChain(leaf, supplied, trusted,
                options.ServerCertificateValidator != null, options.CheckCertificateRevocation);
            if (options.ServerCertificateValidator != null && !options.ServerCertificateValidator(leaf))
                throw new UaException(0x801A0000, "Application rejected the server certificate.");
        }
        finally
        {
            foreach (var certificate in supplied) certificate.Dispose();
            foreach (var certificate in trusted) certificate.Dispose();
        }
    }

    internal void CheckSession(CreateSessionResponse response, SecurityPolicy policy)
    {
        var endpoints = response.ServerEndpoints ?? [];
        if (_discovered != null && _selected != null)
            CheckEndpoints(_discovered, endpoints, _selected.TransportProfileUri);

        var matching = endpoints.Where(ep => ep.SecurityPolicyUri == policy.Uri && ep.SecurityMode == policy.SecurityMode
            && (_selected == null || ep.EndpointUrl == _selected.EndpointUrl)).ToArray();
        var endpoint = matching.FirstOrDefault();
        bool secure = policy.SecurityMode != MessageSecurityMode.None;
        bool usesCertificate = secure || options.UserIdentity.Type == UserTokenType.Certificate ||
            options.UserIdentity.Type == UserTokenType.UserName && matching.SelectMany(ep => ep.UserIdentityTokens ?? []).Any(t =>
                t.TokenType == UserTokenType.UserName && !string.IsNullOrEmpty(t.SecurityPolicyUri)
                && SecurityPolicyFactory.IsSecurePolicy(t.SecurityPolicyUri));
        if (!usesCertificate) return;
        UaConnection.CheckSessionNonce(response.ServerNonce, true);
        string? serverUri = endpoint?.ServerDescription?.ApplicationUri;
        if (string.IsNullOrEmpty(serverUri) || _applicationUri != null && _applicationUri != serverUri)
            throw new UaException(0x80170000, "CreateSession returned an inconsistent server ApplicationUri.");
        if (response.ServerCertificate is not { Length: > 0 } bytes)
            throw new UaException(0x80120000, "CreateSession did not return the required certificate.");
        using var leaf = new X509Certificate2(bytes);
        if (secure && !leaf.RawDataMemory.Span.SequenceEqual(policy.ReceiverCertificate))
            throw new UaException(0x80120000, "Session and channel certificates differ.");
        _applicationUri = serverUri;
        if (!secure)
        {
            _certificate = bytes;
            ValidateCertificate();
        }
    }

    internal static void CheckEndpoints(EndpointDescription[] discovered, EndpointDescription[] returned, string? profile)
    {
        static bool SameTokens(UserTokenPolicy[]? left, UserTokenPolicy[]? right)
        {
            static (string, UserTokenType, string, string, string) Key(UserTokenPolicy token) => (token.PolicyId ?? "", token.TokenType,
                token.IssuedTokenType ?? "", token.IssuerEndpointUrl ?? "", token.SecurityPolicyUri ?? "");
            var remaining = (right ?? []).Select(Key).ToList();
            return (left ?? []).All(token => remaining.Remove(Key(token))) && remaining.Count == 0;
        }

        var actual = returned.Where(ep => ep.TransportProfileUri == profile).ToList();
        foreach (var ep in discovered.Where(ep => ep.TransportProfileUri == profile))
        {
            int match = actual.FindIndex(candidate =>
                ep.ServerDescription?.ApplicationUri == candidate.ServerDescription?.ApplicationUri &&
                ep.EndpointUrl == candidate.EndpointUrl && ep.SecurityMode == candidate.SecurityMode &&
                ep.SecurityPolicyUri == candidate.SecurityPolicyUri && ep.SecurityLevel == candidate.SecurityLevel &&
                SameTokens(ep.UserIdentityTokens, candidate.UserIdentityTokens));
            if (match < 0) throw new UaException(0x80130000, "CreateSession endpoint differs from GetEndpoints.");
            actual.RemoveAt(match);
        }
        if (actual.Count != 0) throw new UaException(0x80130000, "Unexpected endpoint in CreateSession.");
    }
}
