using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TinyUa.Core.Types;

namespace TinyUa.Core.Security.Certificates;

internal static class CertificateValidator
{
    // UA encodes a leaf followed by zero or more concatenated DER issuer certificates.
    internal static X509Certificate2Collection ParseChain(byte[] data)
    {
        var certificates = new X509Certificate2Collection();
        try
        {
            var reader = new AsnReader(data, AsnEncodingRules.DER);
            while (reader.HasData)
                certificates.Add(new X509Certificate2(reader.ReadEncodedValue().Span));
            if (certificates.Count == 0) throw new CryptographicException("Missing server certificate.");
            return certificates;
        }
        catch
        {
            foreach (var cert in certificates) cert.Dispose();
            throw;
        }
    }

    internal static void ValidateChain(X509Certificate2 leaf, X509Certificate2Collection issuers,
        X509Certificate2Collection trusted, bool hasTrustCallback, bool checkRevocation)
    {
        using var key = leaf.GetRSAPublicKey();
        if (key == null || key.KeySize is < 2048 or > 4096 ||
            leaf.SignatureAlgorithm.Value is not ("1.2.840.113549.1.1.11" or "1.2.840.113549.1.1.12" or "1.2.840.113549.1.1.13" or "1.2.840.113549.1.1.10"))
            throw new UaException(0x81140000, "Server certificate does not meet the RSA security policy.");
        var usage = leaf.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        const X509KeyUsageFlags required = X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment;
        if (usage != null && (usage.KeyUsages & required) != required)
            throw new UaException(0x80180000, "Server certificate lacks signing or key encipherment usage.");

        using var chain = new X509Chain();
        var policy = chain.ChainPolicy;
        policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        policy.RevocationMode = checkRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck;
        policy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        policy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
        policy.DisableCertificateDownloads = true;
        policy.ExtraStore.AddRange(issuers);
        policy.ExtraStore.AddRange(trusted);
        // A pinned peer still needs a complete, valid chain. Only UntrustedRoot
        // can be resolved by application trust, never a missing or invalid issuer.
        if (chain.Build(leaf)) return;
        var flags = chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (all, item) => all | item.Status);
        if (flags.HasFlag(X509ChainStatusFlags.Revoked)) throw new UaException(0x801D0000, "Server certificate revoked.");
        if (flags.HasFlag(X509ChainStatusFlags.PartialChain)) throw new UaException(0x810D0000, "Incomplete server certificate chain.");
        if (flags.HasFlag(X509ChainStatusFlags.NotTimeValid)) throw new UaException(0x80140000, "Server certificate outside its validity period.");
        if (flags.HasFlag(X509ChainStatusFlags.NotValidForUsage)) throw new UaException(0x80180000, "Invalid server certificate purpose.");
        if ((flags & (X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation)) != 0)
            throw new UaException(0x801B0000, "Server certificate revocation status unavailable.");
        if (flags != X509ChainStatusFlags.UntrustedRoot)
            throw new UaException(0x80120000, $"Server certificate chain failed validation ({flags}).");
        if (!hasTrustCallback && !chain.ChainElements.Cast<X509ChainElement>().Any(e =>
            trusted.Cast<X509Certificate2>().Any(pin => pin.RawDataMemory.Span.SequenceEqual(e.Certificate.RawDataMemory.Span))))
            throw new UaException(0x801A0000, "Server certificate is not trusted.");
    }
}
