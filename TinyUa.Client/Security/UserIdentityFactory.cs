using TinyUa.Client.Services;
using TinyUa.Core.Security;
using TinyUa.Core.Security.Certificates;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TinyUa.Client.Security
{
    /// <summary>
    /// Builds the <see cref="UserIdentityToken"/> for ActivateSession from the configured
    /// identity options and the CreateSession response (server nonce / certificate).
    /// </summary>
    internal static class UserIdentityFactory
    {
        internal static UserIdentityToken Build(
            UserIdentityOptions identityOptions,
            CreateSessionResponse createResponse,
            SecurityPolicy policy,
            string? userTokenPolicyId,
            string? endpointUrl = null)
        {
            // CreateSession includes the endpoint's token policies even for a None channel,
            // where certificate discovery was not needed. PolicyId is required for anonymous
            // identities too, and token encryption can differ from the channel policy.
            var endpoints = createResponse.ServerEndpoints?
                .Where(e => e.SecurityPolicyUri == policy.Uri && e.SecurityMode == policy.SecurityMode)
                .OrderByDescending(e => string.Equals(e.EndpointUrl, endpointUrl, StringComparison.OrdinalIgnoreCase))
                .ToArray();
            var tokenPolicy = endpoints?
                .SelectMany(e => e.UserIdentityTokens ?? Array.Empty<UserTokenPolicy>())
                .FirstOrDefault(t => t.TokenType == identityOptions.Type &&
                    (userTokenPolicyId == null || (t.PolicyId ?? "") == userTokenPolicyId));
            if (createResponse.ServerEndpoints is { Length: > 0 } && tokenPolicy == null)
                throw new InvalidOperationException($"Server endpoint does not advertise a matching {identityOptions.Type} user token policy.");
            userTokenPolicyId = tokenPolicy?.PolicyId ?? userTokenPolicyId;
            var tokenSecurityPolicy = string.IsNullOrEmpty(tokenPolicy?.SecurityPolicyUri)
                ? policy.Uri : tokenPolicy.SecurityPolicyUri;

            if (identityOptions.Type == UserTokenType.UserName)
            {
                if (SecurityPolicyFactory.IsSecurePolicy(tokenSecurityPolicy) &&
                    (createResponse.ServerNonce is not { Length: >= 32 and <= 128 } ||
                     createResponse.ServerCertificate is not { Length: > 0 }))
                    throw new InvalidOperationException("Server nonce and certificate are required to encrypt the user identity token.");
                return UserIdentityToken.CreateUserName(
                    identityOptions.Username ?? "",
                    identityOptions.Password ?? "",
                    userTokenPolicyId,
                    createResponse.ServerNonce,
                    createResponse.ServerCertificate,
                    tokenSecurityPolicy);
            }

            if (identityOptions.Type == UserTokenType.Certificate)
            {
                if (string.IsNullOrEmpty(identityOptions.CertificatePath))
                    throw new InvalidOperationException("A user certificate path is required for X509 identity.");
                using var certificate = LoadUserCertificate(identityOptions);
                using var key = certificate.GetRSAPrivateKey()
                    ?? throw new InvalidOperationException("The user certificate requires an RSA private key.");
                if (createResponse.ServerCertificate is not { Length: > 0 } || createResponse.ServerNonce is not { Length: >= 32 and <= 128 })
                    throw new InvalidOperationException("Server certificate and nonce are required for X509 identity.");
                var signaturePolicy = SecurityPolicyFactory.IsSecurePolicy(tokenSecurityPolicy)
                    ? tokenSecurityPolicy : policy.Uri;
                if (!SecurityPolicyFactory.IsSecurePolicy(signaturePolicy))
                    throw new InvalidOperationException("X509 identity requires a signature security policy.");
                bool pss = signaturePolicy.EndsWith("#Aes256_Sha256_RsaPss", StringComparison.Ordinal);
                var signedData = new byte[createResponse.ServerCertificate.Length + createResponse.ServerNonce.Length];
                createResponse.ServerCertificate.CopyTo(signedData, 0);
                createResponse.ServerNonce.CopyTo(signedData, createResponse.ServerCertificate.Length);
                return new UserIdentityToken
                {
                    TokenType = UserTokenType.Certificate,
                    PolicyId = userTokenPolicyId,
                    IssuedId = certificate.RawData,
                    SecurityPolicyUri = signaturePolicy,
                    SignatureData = key.SignData(signedData, HashAlgorithmName.SHA256,
                        pss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1),
                    SignatureAlgorithm = pss ? "http://opcfoundation.org/UA/security/rsa-pss-sha2-256"
                        : "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
                };
            }

            if (identityOptions.Type != UserTokenType.Anonymous)
                throw new NotSupportedException($"Unsupported user identity type: {identityOptions.Type}");

            var anonymous = UserIdentityToken.Anonymous();
            anonymous.PolicyId = userTokenPolicyId;
            return anonymous;
        }

        private static X509Certificate2 LoadUserCertificate(UserIdentityOptions options)
        {
            if (string.IsNullOrEmpty(options.PrivateKeyPath))
                return CertificateLoader.LoadCertificate(options.CertificatePath!, options.PrivateKeyPassword);
            var (certificate, key) = CertificateLoader.LoadCertificateWithKey(options.CertificatePath!, options.PrivateKeyPath);
            key.Dispose();
            return certificate;
        }
    }
}
