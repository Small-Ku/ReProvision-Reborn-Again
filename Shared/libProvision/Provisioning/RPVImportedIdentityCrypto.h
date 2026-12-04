#pragma once

#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#include <openssl/pkcs7.h>
#include <stddef.h>
#include <mutex>

// OpenSSL 1.0.2 requires explicit algorithm registration before the first parse.
static inline void RPVInitializeIdentityCrypto() {
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    static std::once_flag initialized;
    std::call_once(initialized, [] { OpenSSL_add_all_algorithms(); });
#endif
}

// The caller owns the returned key and certificate only on success.
static inline bool RPVParseImportedPKCS12(const unsigned char *bytes, size_t size, const char *password, EVP_PKEY **key, X509 **cert) {
    *key = NULL;
    *cert = NULL;
    if (!bytes || !size || size > 1024 * 1024 || !password) return false;
    RPVInitializeIdentityCrypto();
    const unsigned char *cursor = bytes;
    PKCS12 *archive = d2i_PKCS12(NULL, &cursor, (long)size);
    bool valid = archive && cursor == bytes + size &&
        PKCS12_parse(archive, password, key, cert, NULL) == 1 &&
        *key && *cert && X509_check_private_key(*cert, *key) == 1;
    PKCS12_free(archive);
    if (!valid) {
        EVP_PKEY_free(*key);
        X509_free(*cert);
        *key = NULL;
        *cert = NULL;
    }
    return valid;
}

static inline bool RPVImportedCertificateIsCurrent(X509 *cert) {
    return cert && X509_cmp_current_time(X509_get_notBefore(cert)) < 0 &&
        X509_cmp_current_time(X509_get_notAfter(cert)) > 0;
}

// Check CMS payload integrity. The operating system still validates Apple's trust chain
// when it installs the app; this is a certificate/profile consistency check, not a trust decision.
static inline BIO *RPVDecodeImportedIdentityProfile(const unsigned char *bytes, size_t size) {
    if (!bytes || !size || size > 16 * 1024 * 1024) return NULL;
    RPVInitializeIdentityCrypto();
    const unsigned char *cursor = bytes;
    PKCS7 *profile = d2i_PKCS7(NULL, &cursor, (long)size);
    BIO *payload = BIO_new(BIO_s_mem());
    bool valid = profile && cursor == bytes + size && payload &&
        PKCS7_verify(profile, NULL, NULL, NULL, payload, PKCS7_NOVERIFY | PKCS7_BINARY) == 1;
    PKCS7_free(profile);
    if (!valid) { BIO_free(payload); return NULL; }
    return payload;
}
