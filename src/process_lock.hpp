#pragma once

// A named lock shared by every process of the same user. SsoProvider holds it while it refreshes or
// replaces a stored session, so two programs (or two copies of one) cannot redeem the same rotating
// refresh token at once. Not installed.

#include <memory>
#include <string>

namespace ccppoauth2::internal {

class ProcessLock {
public:
    /// Blocks until acquired (at most ~2 minutes, then throws std::runtime_error).
    explicit ProcessLock(const std::string& name);
    ~ProcessLock();
    ProcessLock(const ProcessLock&) = delete;
    ProcessLock& operator=(const ProcessLock&) = delete;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace ccppoauth2::internal
