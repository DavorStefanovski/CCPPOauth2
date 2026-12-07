#include <stdexcept>
#include <string>

#include "ccppoauth2/pkce_flow.hpp"

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#else
#include <spawn.h>
#include <sys/wait.h>
extern char** environ;
#endif

namespace ccppoauth2 {

void open_system_browser(const std::string& url) {
    // Only ever hand http(s) URLs to the OS: no file:, custom schemes or option-looking strings.
    if (url.rfind("https://", 0) != 0 && url.rfind("http://", 0) != 0) {
        throw std::runtime_error("Refusing to open a non-http(s) URL in the browser");
    }

#ifdef _WIN32
    const int len = MultiByteToWideChar(CP_UTF8, 0, url.c_str(), -1, nullptr, 0);
    if (len <= 0) throw std::runtime_error("Browser URL is not valid UTF-8");
    std::wstring wide(static_cast<std::size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, url.c_str(), -1, wide.data(), len);
    // ShellExecute opens the URL directly; no cmd.exe, so '&' in the query is not interpreted.
    const auto result = reinterpret_cast<INT_PTR>(
        ShellExecuteW(nullptr, L"open", wide.c_str(), nullptr, nullptr, SW_SHOWNORMAL));
    if (result <= 32) throw std::runtime_error("Failed to launch the default browser");
#else
#ifdef __APPLE__
    const char* opener = "open";
#else
    const char* opener = "xdg-open";
#endif
    const char* argv[] = {opener, url.c_str(), nullptr};
    pid_t pid = 0;
    if (posix_spawnp(&pid, opener, nullptr, nullptr, const_cast<char* const*>(argv), environ) != 0) {
        throw std::runtime_error(std::string("Failed to launch ") + opener);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        throw std::runtime_error(std::string(opener) + " could not open the browser");
    }
#endif
}

void open_private_browser(const std::string& url) {
    if (url.rfind("https://", 0) != 0 && url.rfind("http://", 0) != 0) {
        throw std::runtime_error("Refusing to open a non-http(s) URL in the browser");
    }
    if (url.find('"') != std::string::npos) {
        throw std::runtime_error("Browser URL contains a quote character");
    }

#ifdef _WIN32
    struct Candidate {
        const wchar_t* exe;  // resolved through the registered "App Paths", no PATH needed
        const wchar_t* flag;
    };
    const Candidate candidates[] = {
        {L"msedge.exe", L"--inprivate"},
        {L"chrome.exe", L"--incognito"},
        {L"firefox.exe", L"-private-window"},
    };
    const int len = MultiByteToWideChar(CP_UTF8, 0, url.c_str(), -1, nullptr, 0);
    if (len <= 0) throw std::runtime_error("Browser URL is not valid UTF-8");
    std::wstring wide(static_cast<std::size_t>(len - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, url.c_str(), -1, wide.data(), len);

    for (const auto& c : candidates) {
        const std::wstring args = std::wstring(c.flag) + L" \"" + wide + L"\"";
        const auto result = reinterpret_cast<INT_PTR>(
            ShellExecuteW(nullptr, L"open", c.exe, args.c_str(), nullptr, SW_SHOWNORMAL));
        if (result > 32) return;
    }
#elif defined(__APPLE__)
    struct Candidate { const char* app; const char* flag; };
    const Candidate candidates[] = {
        {"Microsoft Edge", "--inprivate"}, {"Google Chrome", "--incognito"}, {"Firefox", "-private-window"}};
    for (const auto& c : candidates) {
        const char* argv[] = {"open", "-na", c.app, "--args", c.flag, url.c_str(), nullptr};
        pid_t pid = 0;
        if (posix_spawnp(&pid, "open", nullptr, nullptr, const_cast<char* const*>(argv), environ) != 0) continue;
        int status = 0;
        if (waitpid(pid, &status, 0) >= 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0) return;
    }
#else
    struct Candidate { const char* exe; const char* flag; };
    const Candidate candidates[] = {{"microsoft-edge", "--inprivate"},
                                    {"google-chrome", "--incognito"},
                                    {"chromium", "--incognito"},
                                    {"firefox", "--private-window"}};
    for (const auto& c : candidates) {
        const char* argv[] = {c.exe, c.flag, url.c_str(), nullptr};
        pid_t pid = 0;
        // Do not wait: a browser that was not already running stays in the foreground.
        if (posix_spawnp(&pid, c.exe, nullptr, nullptr, const_cast<char* const*>(argv), environ) == 0) return;
    }
#endif
    throw std::runtime_error("No supported browser (Edge, Chrome, Firefox) found for a private window");
}

}  // namespace ccppoauth2
