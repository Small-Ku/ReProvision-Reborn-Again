#include "../../Shared/libProvision/Provisioning/RPVImportedIdentityCrypto.h"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <vector>
#include <string>

static void check(bool ok, const char *message) {
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", message);
    if (!ok) std::exit(1);
}
static std::vector<unsigned char> read(const char *path) {
    std::ifstream in(path, std::ios::binary);
    return std::vector<unsigned char>(std::istreambuf_iterator<char>(in), {});
}
int main(int argc, char **argv) {
    if (argc != 8) return 2;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    auto p12 = read(argv[1]);
    check(RPVParseImportedPKCS12(p12.data(), p12.size(), "test-password", &key, &cert), "encrypted PKCS12 imports");
    check(RPVImportedCertificateIsCurrent(cert), "valid certificate accepted");
    auto other = read(argv[2]);
    const unsigned char *cursor = other.data();
    X509 *different = d2i_X509(NULL, &cursor, (long)other.size());
    check(different && X509_check_private_key(different, key) != 1, "unrelated certificate does not match imported key");
    X509_free(different);
    EVP_PKEY_free(key);
    X509_free(cert);
    check(!RPVParseImportedPKCS12(p12.data(), p12.size(), "wrong", &key, &cert) && !key && !cert, "wrong password rejected without returning partial identity");
    p12.push_back(0);
    check(!RPVParseImportedPKCS12(p12.data(), p12.size(), "test-password", &key, &cert), "trailing data rejected");
    p12.resize(10);
    check(!RPVParseImportedPKCS12(p12.data(), p12.size(), "test-password", &key, &cert), "truncated archive rejected");
    auto empty = read(argv[3]);
    check(RPVParseImportedPKCS12(empty.data(), empty.size(), "", &key, &cert), "empty password archive imports");
    EVP_PKEY_free(key);
    X509_free(cert);
    auto unprotected = read(argv[6]);
    check(!RPVParseImportedPKCS12(unprotected.data(), unprotected.size(), "", &key, &cert) && !key && !cert, "no MAC requires explicit consent");
    check(RPVParseImportedPKCS12(unprotected.data(), unprotected.size(), "", &key, &cert, true), "explicit unprotected identity imports");
    EVP_PKEY_free(key); X509_free(cert);
    auto mismatched = read(argv[7]);
    check(!RPVParseImportedPKCS12(mismatched.data(), mismatched.size(), "", &key, &cert, true) && !key && !cert, "unprotected mismatched identity rejected");
    auto protectedArchive = read(argv[1]);
    check(!RPVParseImportedPKCS12(protectedArchive.data(), protectedArchive.size(), "wrong", &key, &cert, true) && !key && !cert, "unprotected consent never bypasses an existing MAC");
    auto cms = read(argv[4]);
    auto expected = read(argv[5]);
    BIO *payload = RPVDecodeImportedIdentityProfile(cms.data(), cms.size());
    char *bytes = NULL;
    long size = payload ? BIO_get_mem_data(payload, &bytes) : -1;
    check(size >= 0 && std::vector<unsigned char>(bytes, bytes + size) == expected, "signed CMS yields intact profile payload");
    BIO_free(payload);
    cms.push_back(0);
    check(!RPVDecodeImportedIdentityProfile(cms.data(), cms.size()), "CMS with trailing data rejected");
    cms.resize(cms.size() / 2);
    check(!RPVDecodeImportedIdentityProfile(cms.data(), cms.size()), "truncated CMS rejected");
}
