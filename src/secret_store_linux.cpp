// Linux backend: the freedesktop Secret Service (GNOME Keyring, KWallet, KeePassXC) via libsecret.

#include <libsecret/secret.h>

#include <memory>

#include "ccppoauth2/secret_store.hpp"

namespace ccppoauth2 {

namespace {

const SecretSchema* schema() {
    static const SecretSchema s = {"io.github.ccppoauth2.Secret",
                                   SECRET_SCHEMA_NONE,
                                   {{"service", SECRET_SCHEMA_ATTRIBUTE_STRING},
                                    {"account", SECRET_SCHEMA_ATTRIBUTE_STRING},
                                    {"NULL", SECRET_SCHEMA_ATTRIBUTE_STRING}}};
    return &s;
}

[[noreturn]] void raise(GError* error, const char* what) {
    const std::string message = std::string(what) + ": " + (error && error->message ? error->message : "unknown error");
    if (error) g_error_free(error);
    throw SecretStoreError(message);
}

class SecretServiceStore : public SecretStore {
public:
    void set(const std::string& service, const std::string& account, const std::string& secret) override {
        GError* error = nullptr;
        const std::string label = service + " (" + account + ")";
        const gboolean ok = secret_password_store_sync(schema(), SECRET_COLLECTION_DEFAULT, label.c_str(),
                                                       secret.c_str(), nullptr, &error, "service", service.c_str(),
                                                       "account", account.c_str(), nullptr);
        if (!ok || error) raise(error, "Secret Service store failed");
    }

    std::optional<std::string> get(const std::string& service, const std::string& account) override {
        GError* error = nullptr;
        gchar* value = secret_password_lookup_sync(schema(), nullptr, &error, "service", service.c_str(), "account",
                                                   account.c_str(), nullptr);
        if (error) raise(error, "Secret Service lookup failed");
        if (!value) return std::nullopt;
        std::string out(value);
        secret_password_free(value);
        return out;
    }

    void remove(const std::string& service, const std::string& account) override {
        GError* error = nullptr;
        secret_password_clear_sync(schema(), nullptr, &error, "service", service.c_str(), "account", account.c_str(),
                                   nullptr);
        if (error) raise(error, "Secret Service clear failed");
    }
};

}  // namespace

bool os_secret_store_available() { return true; }

std::shared_ptr<SecretStore> make_os_secret_store() { return std::make_shared<SecretServiceStore>(); }

}  // namespace ccppoauth2
