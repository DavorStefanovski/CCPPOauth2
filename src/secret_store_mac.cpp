// macOS Keychain backend (Security.framework, generic password items).

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include <memory>

#include "ccppoauth2/secret_store.hpp"

namespace ccppoauth2 {

namespace {

// Owns one Core Foundation object.
template <class T>
class Cf {
public:
    Cf() = default;
    explicit Cf(T ref) : ref_(ref) {}
    Cf(const Cf&) = delete;
    Cf& operator=(const Cf&) = delete;
    ~Cf() {
        if (ref_) CFRelease(ref_);
    }
    T get() const { return ref_; }
    T* out() { return &ref_; }

private:
    T ref_ = nullptr;
};

Cf<CFStringRef> cf_string(const std::string& s) {
    return Cf<CFStringRef>(CFStringCreateWithBytes(kCFAllocatorDefault, reinterpret_cast<const UInt8*>(s.data()),
                                                   static_cast<CFIndex>(s.size()), kCFStringEncodingUTF8, false));
}

std::string status_text(OSStatus status) {
    std::string out = "Keychain error " + std::to_string(static_cast<int>(status));
    Cf<CFStringRef> msg(SecCopyErrorMessageString(status, nullptr));
    if (msg.get()) {
        char buf[256];
        if (CFStringGetCString(msg.get(), buf, sizeof buf, kCFStringEncodingUTF8)) out += std::string(": ") + buf;
    }
    return out;
}

Cf<CFMutableDictionaryRef> new_dictionary() {
    return Cf<CFMutableDictionaryRef>(CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
                                                                &kCFTypeDictionaryValueCallBacks));
}

// Query dictionary identifying one item.
Cf<CFMutableDictionaryRef> make_query(const std::string& service, const std::string& account) {
    auto q = new_dictionary();
    const auto svc = cf_string(service);
    const auto acct = cf_string(account);
    CFDictionarySetValue(q.get(), kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(q.get(), kSecAttrService, svc.get());
    CFDictionarySetValue(q.get(), kSecAttrAccount, acct.get());
    return q;
}

class KeychainSecretStore : public SecretStore {
public:
    void set(const std::string& service, const std::string& account, const std::string& secret) override {
        const Cf<CFDataRef> data(CFDataCreate(kCFAllocatorDefault, reinterpret_cast<const UInt8*>(secret.data()),
                                              static_cast<CFIndex>(secret.size())));
        auto query = make_query(service, account);
        auto attrs = new_dictionary();
        CFDictionarySetValue(attrs.get(), kSecValueData, data.get());

        OSStatus status = SecItemUpdate(query.get(), attrs.get());
        if (status == errSecItemNotFound) {
            CFDictionarySetValue(query.get(), kSecValueData, data.get());
            status = SecItemAdd(query.get(), nullptr);
        }
        if (status != errSecSuccess) throw SecretStoreError(status_text(status));
    }

    std::optional<std::string> get(const std::string& service, const std::string& account) override {
        auto query = make_query(service, account);
        CFDictionarySetValue(query.get(), kSecReturnData, kCFBooleanTrue);
        CFDictionarySetValue(query.get(), kSecMatchLimit, kSecMatchLimitOne);

        Cf<CFTypeRef> result;
        const OSStatus status = SecItemCopyMatching(query.get(), result.out());
        if (status == errSecItemNotFound) return std::nullopt;
        if (status != errSecSuccess) throw SecretStoreError(status_text(status));
        const auto data = static_cast<CFDataRef>(result.get());
        return std::string(reinterpret_cast<const char*>(CFDataGetBytePtr(data)),
                           static_cast<std::size_t>(CFDataGetLength(data)));
    }

    void remove(const std::string& service, const std::string& account) override {
        auto query = make_query(service, account);
        const OSStatus status = SecItemDelete(query.get());
        if (status != errSecSuccess && status != errSecItemNotFound) throw SecretStoreError(status_text(status));
    }
};

}  // namespace

bool os_secret_store_available() { return true; }

std::shared_ptr<SecretStore> make_os_secret_store() { return std::make_shared<KeychainSecretStore>(); }

}  // namespace ccppoauth2
