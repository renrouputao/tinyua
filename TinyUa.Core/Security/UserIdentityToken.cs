using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TinyUa.Core.Binary;
using TinyUa.Core.Types;
using System.Buffers.Binary;

namespace TinyUa.Core.Security
{
    /// <summary>
    /// Enumerates the OPC UA user identity token types supported for session authentication.
    /// </summary>
    public enum UserTokenType
    {
        /// <summary>Anonymous login (no credentials).</summary>
        Anonymous = 0,
        /// <summary>Username and password authentication.</summary>
        UserName = 1,
        /// <summary>X.509 certificate-based authentication.</summary>
        Certificate = 2,
        /// <summary>Issued token (e.g. WS-Trust).</summary>
        Issued = 3,
        /// <summary>Kerberos ticket.</summary>
        Kerberos = 4
    }

    /// <summary>
    /// Represents an OPC UA user identity token used to authenticate a session.
    /// Supports anonymous and username/password tokens with optional encryption.
    /// </summary>
    public class UserIdentityToken
    {
        /// <summary>
        /// Gets or sets the type of user identity token.
        /// </summary>
        public UserTokenType TokenType { get; set; }

        /// <summary>
        /// Gets or sets the policy ID for the selected user token policy from the server's endpoint.
        /// </summary>
        public string? PolicyId { get; set; }

        /// <summary>
        /// Gets or sets the issued token data (used for Issued token type).
        /// </summary>
        public byte[]? IssuedId { get; set; }

        /// <summary>
        /// Gets or sets the signature data for the token.
        /// </summary>
        public byte[]? SignatureData { get; set; }

        /// <summary>Algorithm URI for the X509 user-token signature.</summary>
        public string? SignatureAlgorithm { get; set; }

        /// <summary>
        /// Gets or sets the username for UserName token type.
        /// </summary>
        public string? Username { get; set; }

        /// <summary>
        /// Gets or sets the password bytes for UserName token type.
        /// May be encrypted depending on security configuration.
        /// </summary>
        public byte[]? Password { get; set; }

        /// <summary>
        /// Gets or sets the security policy URI used for password encryption.
        /// </summary>
        public string? SecurityPolicyUri { get; set; }

        /// <summary>
        /// Gets or sets the encryption algorithm URI used when the password was encrypted.
        /// </summary>
        public string? EncryptionAlgorithm { get; set; }

        /// <summary>
        /// Creates an anonymous user identity token.
        /// </summary>
        /// <returns>A new <see cref="UserIdentityToken"/> configured for anonymous authentication.</returns>
        public static UserIdentityToken Anonymous()
        {
            return new UserIdentityToken
            {
                TokenType = UserTokenType.Anonymous,
                PolicyId = null,
                IssuedId = null,
                SignatureData = null
            };
        }

        /// <summary>
        /// Creates a username/password user identity token, optionally encrypting the password
        /// using the server certificate and nonce when a secure policy is specified.
        /// </summary>
        /// <param name="username">The user name.</param>
        /// <param name="password">The plain-text password.</param>
        /// <param name="policyId">Optional policy ID from the server endpoint.</param>
        /// <param name="serverNonce">Optional server nonce for encryption.</param>
        /// <param name="serverCertificate">Optional server certificate for RSA encryption.</param>
        /// <param name="securityPolicyUri">Optional security policy URI. When provided with a secure policy, the password is encrypted.</param>
        /// <returns>A new <see cref="UserIdentityToken"/> configured for username authentication.</returns>
        public static UserIdentityToken CreateUserName(
            string username,
            string password,
            string? policyId = null,
            byte[]? serverNonce = null,
            byte[]? serverCertificate = null,
            string? securityPolicyUri = null)
        {
            var passwordBytes = Encoding.UTF8.GetBytes(password);
            var token = new UserIdentityToken
            {
                TokenType = UserTokenType.UserName,
                PolicyId = policyId,
                Username = username,
                Password = passwordBytes,
                SecurityPolicyUri = securityPolicyUri
            };

            if (string.IsNullOrEmpty(securityPolicyUri) || !SecurityPolicyFactory.IsSecurePolicy(securityPolicyUri))
                return token;
            try
            {
                if (serverNonce is not { Length: >= 32 and <= 128 } || serverCertificate is not { Length: > 0 })
                    throw new CryptographicException("A valid session nonce and server certificate are required.");
                (token.Password, token.EncryptionAlgorithm) =
                    EncryptPassword(passwordBytes, serverNonce, serverCertificate, SecurityPolicyFactory.NormalizePolicyUri(securityPolicyUri));
                return token;
            }
            finally { CryptographicOperations.ZeroMemory(passwordBytes); }
        }

        /// <summary>
        /// Encrypts a password using the server's public RSA key from its certificate.
        /// The plaintext is the concatenation of password + server nonce, length-prefixed.
        /// </summary>
        /// <param name="password">The password bytes.</param>
        /// <param name="serverNonce">The server nonce.</param>
        /// <param name="serverCertificate">The DER-encoded X.509 server certificate.</param>
        /// <param name="securityPolicyUri">The security policy URI (determines OAEP hash).</param>
        /// <returns>A tuple containing the encrypted bytes and the algorithm URI.</returns>
        private static (byte[] encrypted, string algorithmUri) EncryptPassword(
            byte[] password, byte[] serverNonce, byte[] serverCertificate, string securityPolicyUri)
        {
            using var cert = new X509Certificate2(serverCertificate);
            using var rsa = cert.GetRSAPublicKey()
                ?? throw new CryptographicException("Server certificate requires an RSA public key.");
            if (rsa.KeySize is < 2048 or > 4096)
                throw new CryptographicException("Invalid server public key size.");
            bool pss = securityPolicyUri.EndsWith("#Aes256_Sha256_RsaPss", StringComparison.Ordinal);
            bool aes128 = securityPolicyUri.EndsWith("#Aes128_Sha256_RsaOaep", StringComparison.Ordinal);
            if (!pss && !aes128 && !securityPolicyUri.EndsWith("#Basic256Sha256", StringComparison.Ordinal))
                throw new NotSupportedException($"Unsupported user token policy {securityPolicyUri}");
            var padding = pss ? RSAEncryptionPadding.OaepSHA256 : RSAEncryptionPadding.OaepSHA1;
            var algorithm = pss ? "http://opcfoundation.org/UA/security/rsa-oaep-sha2-256"
                : "http://www.w3.org/2001/04/xmlenc#rsa-oaep";
            if (password.Length > 64)
                return (EncryptLongSecret(password, serverNonce, securityPolicyUri, cert, rsa, padding, aes128 ? 16 : 32), algorithm);

            var data = new byte[4 + password.Length + serverNonce.Length];
            try
            {
                BinaryPrimitives.WriteInt32LittleEndian(data, data.Length - 4);
                password.CopyTo(data, 4);
                serverNonce.CopyTo(data, 4 + password.Length);
                int capacity = rsa.KeySize / 8 - (pss ? 66 : 42);
                if (data.Length <= capacity) return (rsa.Encrypt(data, padding), algorithm);
                var cipher = new byte[2 * (rsa.KeySize / 8)];
                rsa.Encrypt(data.AsSpan(0, capacity), cipher, padding);
                rsa.Encrypt(data.AsSpan(capacity), cipher.AsSpan(rsa.KeySize / 8), padding);
                return (cipher, algorithm);
            }
            finally { CryptographicOperations.ZeroMemory(data); }
        }

        // OPC 10000-4 §7.40.2.4, RsaEncryptedSecret. The signature covers the
        // complete serialized header (including final length) and encrypted payload.
        private static byte[] EncryptLongSecret(byte[] password, byte[] nonce, string policy,
            X509Certificate2 cert, RSA rsa, RSAEncryptionPadding padding, int keyLength)
        {
            byte[] signingKey = RandomNumberGenerator.GetBytes(32);
            byte[] cipherKey = RandomNumberGenerator.GetBytes(keyLength);
            byte[] iv = RandomNumberGenerator.GetBytes(16);
            using var keys = new BinaryEncoder();
            using var payload = new BinaryEncoder(checked(password.Length + nonce.Length + 26));
            try
            {
                keys.WriteByteString(signingKey);
                keys.WriteByteString(cipherKey);
                keys.WriteByteString(iv);
                var wrapped = rsa.Encrypt(keys.GetBuffer().AsSpan(), padding);
                payload.WriteByteString(nonce);
                payload.WriteByteString(password);
                int pad = (16 - ((payload.Length + 2) % 16)) % 16;
                for (int i = 0; i < pad; i++) payload.WriteByte((byte)pad);
                payload.WriteUInt16((ushort)pad);
                using var aes = Aes.Create();
                aes.Key = cipherKey;
                var encrypted = aes.EncryptCbc(payload.GetBuffer().AsSpan(), iv, PaddingMode.None);

                using var message = new BinaryEncoder();
                NodeIdCodec.Encode(message, new NodeId(17545u));
                message.WriteByte(1);
                int lengthOffset = message.Length;
                message.WriteInt32(0);
                message.WriteString(policy);
                message.WriteByteString(SHA1.HashData(cert.RawData));
                message.WriteDateTime(DateTime.UtcNow);
                message.WriteUInt16(checked((ushort)wrapped.Length));
                message.WriteBytes(wrapped);
                message.WriteBytes(encrypted);
                var signed = message.GetBuffer().AsSpan();
                BinaryPrimitives.WriteInt32LittleEndian(signed[lengthOffset..], checked(signed.Length - lengthOffset - 4 + 32));
                message.WriteBytes(HMACSHA256.HashData(signingKey, signed));
                return message.ToByteArray();
            }
            finally
            {
                keys.Clear();
                payload.Clear();
                CryptographicOperations.ZeroMemory(signingKey);
                CryptographicOperations.ZeroMemory(cipherKey);
                CryptographicOperations.ZeroMemory(iv);
            }
        }
    }
}
