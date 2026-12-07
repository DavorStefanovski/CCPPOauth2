#pragma once

#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace ccppoauth2 {

/// The secret store could not be used (missing backend, locked or unavailable keyring, access denied).
class SecretStoreError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/**
 * @brief A place to keep small secrets (tokens) across program runs.
 *
 * Entries are addressed by (service, account). Implementations are thread-safe.
 * All strings are UTF-8; a secret may be any text up to a few tens of KB.
 */
class SecretStore {
public:
    virtual ~SecretStore() = default;

    /// Create or overwrite. @throws SecretStoreError
    virtual void set(const std::string& service, const std::string& account, const std::string& secret) = 0;
    /// @return the secret, or nullopt if there is none. @throws SecretStoreError on backend failure.
    virtual std::optional<std::string> get(const std::string& service, const std::string& account) = 0;
    /// Delete; a missing entry is not an error. @throws SecretStoreError on backend failure.
    virtual void remove(const std::string& service, const std::string& account) = 0;
};

/// Process-lifetime only. Useful for tests, or as an explicit "do not persist" choice.
class MemorySecretStore : public SecretStore {
public:
    void set(const std::string& service, const std::string& account, const std::string& secret) override {
        std::lock_guard<std::mutex> lock(mutex_);
        items_[{service, account}] = secret;
    }
    std::optional<std::string> get(const std::string& service, const std::string& account) override {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = items_.find({service, account});
        if (it == items_.end()) return std::nullopt;
        return it->second;
    }
    void remove(const std::string& service, const std::string& account) override {
        std::lock_guard<std::mutex> lock(mutex_);
        items_.erase({service, account});
    }

private:
    std::mutex mutex_;
    std::map<std::pair<std::string, std::string>, std::string> items_;
};

/**
 * @brief The operating system's credential store:
 *        Windows Credential Manager, macOS Keychain, or the Secret Service (GNOME Keyring,
 *        KWallet) through libsecret on Linux.
 *
 * Linux builds only get a backend when libsecret was found at configure time
 * (CCPPOAUTH2_WITH_LIBSECRET). Even then a call may fail at runtime on a machine with no
 * running keyring (headless server, container); those failures surface as SecretStoreError.
 *
 * @return false when this build has no backend for the current platform.
 */
bool os_secret_store_available();

/// @throws SecretStoreError if this build has no backend for the current platform.
std::shared_ptr<SecretStore> make_os_secret_store();

}  // namespace ccppoauth2
