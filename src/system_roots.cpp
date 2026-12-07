// OpenSSL headers must come before <wincrypt.h>, which #defines names (X509_NAME, ...)
// that clash with OpenSSL's own.
#include "system_roots.hpp"

#include <openssl/x509.h>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#endif

namespace ccppoauth2::detail {

void load_system_trust_store(SSL_CTX* ctx) {
#ifdef _WIN32
    // vcpkg's OpenSSL has no idea where Windows keeps its CAs, so import them by hand.
    HCERTSTORE store = CertOpenSystemStoreW(0, L"ROOT");
    if (!store) return;
    X509_STORE* x509_store = SSL_CTX_get_cert_store(ctx);
    PCCERT_CONTEXT cert = nullptr;
    while ((cert = CertEnumCertificatesInStore(store, cert)) != nullptr) {
        const unsigned char* der = cert->pbCertEncoded;
        if (X509* x509 = d2i_X509(nullptr, &der, static_cast<long>(cert->cbCertEncoded))) {
            X509_STORE_add_cert(x509_store, x509);  // duplicates are harmless
            X509_free(x509);
        }
    }
    CertCloseStore(store, 0);
#else
    SSL_CTX_set_default_verify_paths(ctx);
#endif
}

}  // namespace ccppoauth2::detail
