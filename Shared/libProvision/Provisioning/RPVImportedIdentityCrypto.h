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

// Accept only an explicitly selected, unprotected PFX containing exactly one
// plaintext key bag and one X.509 certificate bag. Never fall back when a MAC
// exists but verification fails. The caller must also verify the developer team.
static inline bool RPVHasPKCS12MAC(PKCS12 *archive) {
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    return archive->mac != NULL;
#else
    return PKCS12_mac_present(archive) == 1;
#endif
}

static inline bool RPVParseUnprotectedPKCS12(PKCS12 *archive, EVP_PKEY **key, X509 **cert) {
    STACK_OF(PKCS7) *safes = PKCS12_unpack_authsafes(archive);
    bool ok = safes && sk_PKCS7_num(safes) >= 1 && sk_PKCS7_num(safes) <= 2;
    for (int i = 0; ok && i < sk_PKCS7_num(safes); ++i) {
        PKCS7 *safe = sk_PKCS7_value(safes, i);
        if (!safe || !PKCS7_type_is_data(safe)) { ok = false; break; }
        STACK_OF(PKCS12_SAFEBAG) *bags = PKCS12_unpack_p7data(safe);
        ok = bags && sk_PKCS12_SAFEBAG_num(bags) >= 1 && sk_PKCS12_SAFEBAG_num(bags) <= 2;
        for (int j = 0; ok && j < sk_PKCS12_SAFEBAG_num(bags); ++j) {
            PKCS12_SAFEBAG *bag = sk_PKCS12_SAFEBAG_value(bags, j);
            if (!bag) { ok = false; break; }
#if OPENSSL_VERSION_NUMBER < 0x10100000L
            int type = M_PKCS12_bag_type(bag);
#else
            int type = PKCS12_SAFEBAG_get_nid(bag);
#endif
            if (type == NID_keyBag && !*key) {
#if OPENSSL_VERSION_NUMBER < 0x10100000L
                *key = EVP_PKCS82PKEY(bag->value.keybag);
#else
                *key = EVP_PKCS82PKEY(PKCS12_SAFEBAG_get0_p8inf(bag));
#endif
                ok = *key != NULL;
            } else if (type == NID_certBag && !*cert) {
#if OPENSSL_VERSION_NUMBER < 0x10100000L
                *cert = PKCS12_certbag2x509(bag);
#else
                *cert = PKCS12_SAFEBAG_get1_cert(bag);
#endif
                ok = *cert != NULL;
            } else {
                ok = false;
            }
        }
        sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
    }
    sk_PKCS7_pop_free(safes, PKCS7_free);
    return ok && *key && *cert;
}

// The caller owns the returned key and certificate only on success.
static inline bool RPVParseImportedPKCS12(const unsigned char *bytes, size_t size, const char *password, EVP_PKEY **key, X509 **cert, bool allowUnprotected = false) {
    *key = NULL;
    *cert = NULL;
    if (!bytes || !size || size > 1024 * 1024 || !password) return false;
    RPVInitializeIdentityCrypto();
    const unsigned char *cursor = bytes;
    PKCS12 *archive = d2i_PKCS12(NULL, &cursor, (long)size);
    bool valid = false;
    if (archive && cursor == bytes + size) {
        if (RPVHasPKCS12MAC(archive)) {
            valid = PKCS12_parse(archive, password, key, cert, NULL) == 1;
        } else if (allowUnprotected) {
            valid = RPVParseUnprotectedPKCS12(archive, key, cert);
        }
    }
    valid = valid && *key && *cert && X509_check_private_key(*cert, *key) == 1;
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
