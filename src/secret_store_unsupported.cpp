// No OS credential store backend in this build (e.g. Linux without libsecret).

#include "ccppoauth2/secret_store.hpp"

namespace ccppoauth2 {

bool os_secret_store_available() { return false; }

std::shared_ptr<SecretStore> make_os_secret_store() {
    throw SecretStoreError(
        "This build has no OS credential store backend (on Linux, install libsecret-1-dev and reconfigure). "
        "Pass a custom SecretStore or MemorySecretStore instead.");
}

}  // namespace ccppoauth2
