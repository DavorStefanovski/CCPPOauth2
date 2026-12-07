#pragma once

#include <openssl/ssl.h>

namespace ccppoauth2::detail {

/// Make @p ctx trust the operating system's root certificates.
/// Windows: copies the "ROOT" certificate store. Elsewhere: OpenSSL default verify paths.
void load_system_trust_store(SSL_CTX* ctx);

}  // namespace ccppoauth2::detail
