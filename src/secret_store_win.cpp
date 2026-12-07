// Windows Credential Manager backend (advapi32).
//
// A credential blob is limited to CRED_MAX_CREDENTIAL_BLOB_SIZE (2560 bytes), which a set of tokens
// easily exceeds, so a value is split over several credentials:
//   <service>/<account>      -> the chunk count, as decimal text
//   <service>/<account>#<n>  -> chunk n

#include <windows.h>
#include <wincred.h>

#include <algorithm>
#include <memory>
#include <vector>

#include "ccppoauth2/secret_store.hpp"

namespace ccppoauth2 {

namespace {

constexpr std::size_t kChunkSize = 2048;
constexpr std::size_t kMaxChunks = 64;  // 128 KiB, a sanity cap against corrupt headers

std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    const int len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) throw SecretStoreError("Secret store: value is not valid UTF-8");
    std::wstring w(static_cast<std::size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), w.data(), len);
    return w;
}

std::string error_text(DWORD code) { return "Windows error " + std::to_string(code); }

struct CredDeleter {
    void operator()(CREDENTIALW* c) const { CredFree(c); }
};
using CredPtr = std::unique_ptr<CREDENTIALW, CredDeleter>;

std::wstring target_name(const std::string& service, const std::string& account) {
    return widen(service + "/" + account);
}

void write_blob(const std::wstring& target, const std::wstring& user, const std::string& blob) {
    CREDENTIALW cred{};
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = const_cast<LPWSTR>(target.c_str());
    cred.UserName = const_cast<LPWSTR>(user.c_str());
    cred.CredentialBlobSize = static_cast<DWORD>(blob.size());
    cred.CredentialBlob = reinterpret_cast<LPBYTE>(const_cast<char*>(blob.data()));
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;  // this user, survives logoff, does not roam
    if (!CredWriteW(&cred, 0)) {
        throw SecretStoreError("Credential Manager write failed: " + error_text(GetLastError()));
    }
}

std::optional<std::string> read_blob(const std::wstring& target) {
    PCREDENTIALW raw = nullptr;
    if (!CredReadW(target.c_str(), CRED_TYPE_GENERIC, 0, &raw)) {
        const DWORD err = GetLastError();
        if (err == ERROR_NOT_FOUND) return std::nullopt;
        throw SecretStoreError("Credential Manager read failed: " + error_text(err));
    }
    CredPtr cred(raw);
    return std::string(reinterpret_cast<const char*>(cred->CredentialBlob), cred->CredentialBlobSize);
}

void delete_blob(const std::wstring& target) {
    if (!CredDeleteW(target.c_str(), CRED_TYPE_GENERIC, 0)) {
        const DWORD err = GetLastError();
        if (err != ERROR_NOT_FOUND) {
            throw SecretStoreError("Credential Manager delete failed: " + error_text(err));
        }
    }
}

std::size_t parse_count(const std::string& header) {
    try {
        return std::stoul(header);
    } catch (const std::exception&) {
        return 0;
    }
}

std::size_t read_count(const std::wstring& target) {
    const auto header = read_blob(target);
    return header ? std::min(parse_count(*header), kMaxChunks) : 0;
}

class WindowsSecretStore : public SecretStore {
public:
    void set(const std::string& service, const std::string& account, const std::string& secret) override {
        const std::wstring target = target_name(service, account);
        const std::wstring user = widen(account);
        const std::size_t chunks = std::max<std::size_t>(1, (secret.size() + kChunkSize - 1) / kChunkSize);
        if (chunks > kMaxChunks) throw SecretStoreError("Secret store: value is too large");

        const std::size_t old_chunks = read_count(target);
        for (std::size_t i = 0; i < chunks; ++i) {
            write_blob(target + L"#" + std::to_wstring(i), user, secret.substr(i * kChunkSize, kChunkSize));
        }
        for (std::size_t i = chunks; i < old_chunks; ++i) delete_blob(target + L"#" + std::to_wstring(i));
        write_blob(target, user, std::to_string(chunks));  // header last: a torn write is never half-visible
    }

    std::optional<std::string> get(const std::string& service, const std::string& account) override {
        const std::wstring target = target_name(service, account);
        const auto header = read_blob(target);
        if (!header) return std::nullopt;
        const std::size_t chunks = parse_count(*header);
        if (chunks == 0 || chunks > kMaxChunks) return std::nullopt;
        std::string out;
        for (std::size_t i = 0; i < chunks; ++i) {
            const auto part = read_blob(target + L"#" + std::to_wstring(i));
            if (!part) return std::nullopt;
            out += *part;
        }
        return out;
    }

    void remove(const std::string& service, const std::string& account) override {
        const std::wstring target = target_name(service, account);
        const std::size_t chunks = read_count(target);
        delete_blob(target);
        for (std::size_t i = 0; i < chunks; ++i) delete_blob(target + L"#" + std::to_wstring(i));
    }
};

}  // namespace

bool os_secret_store_available() { return true; }

std::shared_ptr<SecretStore> make_os_secret_store() { return std::make_shared<WindowsSecretStore>(); }

}  // namespace ccppoauth2
