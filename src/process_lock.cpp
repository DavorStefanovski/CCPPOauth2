#include "process_lock.hpp"

#include <chrono>
#include <stdexcept>

#include "ccppoauth2.hpp"

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <thread>
#endif

namespace ccppoauth2::internal {

namespace {

std::string lock_id(const std::string& name) {
    std::string hex;
    detail::picosha2::hash256_hex_string(name, hex);
    return "ccppoauth2-" + hex.substr(0, 32);
}

}  // namespace

#ifdef _WIN32

struct ProcessLock::Impl {
    HANDLE mutex = nullptr;
};

ProcessLock::ProcessLock(const std::string& name) : impl_(std::make_unique<Impl>()) {
    const std::string id = "Local\\" + lock_id(name);  // per logon session of this user
    impl_->mutex = CreateMutexA(nullptr, FALSE, id.c_str());
    if (!impl_->mutex) throw std::runtime_error("Cannot create the session lock");
    const DWORD r = WaitForSingleObject(impl_->mutex, 120000);
    if (r != WAIT_OBJECT_0 && r != WAIT_ABANDONED) {  // abandoned = a holder crashed; the lock is ours now
        CloseHandle(impl_->mutex);
        throw std::runtime_error("Timed out waiting for another process that is refreshing the same session");
    }
}

ProcessLock::~ProcessLock() {
    if (impl_ && impl_->mutex) {
        ReleaseMutex(impl_->mutex);
        CloseHandle(impl_->mutex);
    }
}

#else

struct ProcessLock::Impl {
    int fd = -1;
};

ProcessLock::ProcessLock(const std::string& name) : impl_(std::make_unique<Impl>()) {
    const char* dir = std::getenv("XDG_RUNTIME_DIR");
    if (!dir || !*dir) dir = std::getenv("TMPDIR");
    if (!dir || !*dir) dir = "/tmp";
    const std::string path = std::string(dir) + "/" + lock_id(name) + ".lock";

    impl_->fd = ::open(path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (impl_->fd < 0) throw std::runtime_error("Cannot open the session lock file " + path);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    while (::flock(impl_->fd, LOCK_EX | LOCK_NB) != 0) {
        if (errno != EWOULDBLOCK && errno != EINTR) {
            ::close(impl_->fd);
            throw std::runtime_error("Cannot lock " + path);
        }
        if (std::chrono::steady_clock::now() > deadline) {
            ::close(impl_->fd);
            throw std::runtime_error("Timed out waiting for another process that is refreshing the same session");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

ProcessLock::~ProcessLock() {
    if (impl_ && impl_->fd >= 0) {
        ::flock(impl_->fd, LOCK_UN);
        ::close(impl_->fd);
    }
}

#endif

}  // namespace ccppoauth2::internal
