#include <atomic>
#include <cstdlib>

#include "fake_server.hpp"
#include "gtest/gtest.h"

#include "ccppoauth2/http_client.hpp"

using namespace ccppoauth2;
using fake::Reply;
using fake::Seen;
using fake::Server;
namespace http = boost::beast::http;

namespace {

// Sets an environment variable for the scope of a test.
class EnvVar {
public:
    EnvVar(const char* name, const std::string& value) : name_(name) {
        const char* old = std::getenv(name);
        if (old) { had_ = true; old_ = old; }
        set(value);
    }
    ~EnvVar() { set(had_ ? old_ : std::string{}); }

private:
    void set(const std::string& value) const {
#ifdef _WIN32
        _putenv_s(name_.c_str(), value.c_str());  // empty value removes it
#else
        if (value.empty()) unsetenv(name_.c_str()); else setenv(name_.c_str(), value.c_str(), 1);
#endif
    }
    std::string name_, old_;
    bool had_ = false;
};

HttpClientOptions fast_retries(int retries) {
    HttpClientOptions o;
    o.get_retries = retries;
    o.retry_backoff = std::chrono::milliseconds(1);
    o.timeout = std::chrono::seconds(5);
    return o;
}

}  // namespace

TEST(Retry, GetRetriesThroughTemporaryFailures) {
    std::atomic<int> n{0};
    Server s([&](const Seen&) { return ++n < 3 ? Reply{http::status::service_unavailable, "busy"} : Reply{http::status::ok, "{}"}; });
    const auto res = HttpClient(fast_retries(2)).get(s.url("/x"));
    EXPECT_TRUE(res.ok());
    EXPECT_EQ(s.count(), 3u);
}

TEST(Retry, GetGivesUpAfterTheConfiguredRetries) {
    Server s([](const Seen&) { return Reply{http::status::bad_gateway, "bad"}; });
    const auto res = HttpClient(fast_retries(2)).get(s.url("/x"));
    EXPECT_EQ(res.status, 502);
    EXPECT_EQ(s.count(), 3u);  // 1 + 2 retries
}

TEST(Retry, ClientErrorsAreNotRetried) {
    Server s([](const Seen&) { return Reply{http::status::not_found, "nope"}; });
    EXPECT_EQ(HttpClient(fast_retries(2)).get(s.url("/x")).status, 404);
    EXPECT_EQ(s.count(), 1u);
}

TEST(Retry, PostIsNeverRetried) {
    Server s([](const Seen&) { return Reply{http::status::service_unavailable, "busy"}; });
    EXPECT_EQ(HttpClient(fast_retries(2)).post_form(s.url("/token"), "a=b").status, 503);
    EXPECT_EQ(s.count(), 1u);  // replaying a token request could redeem a code or a refresh token twice
}

TEST(Retry, TransportErrorsAreRetriedThenReported) {
    EXPECT_THROW(HttpClient(fast_retries(1)).get("http://127.0.0.1:1/"), std::exception);
}

TEST(Proxy, PlainHttpGoesThroughAnExplicitProxy) {
    Server proxy([](const Seen&) { return Reply{http::status::ok, "via proxy"}; });
    auto options = fast_retries(0);
    options.proxy = "http://user:p%40ss@127.0.0.1:" + proxy.url().substr(proxy.url().rfind(':') + 1);

    const auto res = HttpClient(options).get("http://example.invalid/path?x=1");
    EXPECT_EQ(res.body, "via proxy");
    const Seen seen = proxy.requests().front();
    EXPECT_EQ(seen.target, "http://example.invalid/path?x=1");  // absolute-form request line
    EXPECT_EQ(seen.header("Host"), "example.invalid");
    EXPECT_EQ(seen.header("Proxy-Authorization"), "Basic dXNlcjpwQHNz");
}

TEST(Proxy, EnvironmentVariablesAreHonoured) {
    Server proxy([](const Seen&) { return Reply{http::status::ok, "env proxy"}; });
    const EnvVar env("HTTP_PROXY", proxy.url());
    const EnvVar no("NO_PROXY", "");
    EXPECT_EQ(HttpClient(fast_retries(0)).get("http://example.invalid/").body, "env proxy");
}

TEST(Proxy, NoProxyBypassesIt) {
    Server proxy([](const Seen&) { return Reply{http::status::ok, "env proxy"}; });
    const EnvVar env("HTTP_PROXY", proxy.url());
    const EnvVar no("NO_PROXY", "other.test, .invalid");
    EXPECT_ANY_THROW(HttpClient(fast_retries(0)).get("http://example.invalid/"));  // goes direct, cannot resolve
    EXPECT_EQ(proxy.count(), 0u);
}

TEST(Proxy, LoopbackTargetsNeverUseAProxy) {
    Server origin([](const Seen&) { return Reply{http::status::ok, "direct"}; });
    const EnvVar env("HTTP_PROXY", "http://127.0.0.1:1");  // dead
    EXPECT_EQ(HttpClient(fast_retries(0)).get(origin.url("/")).body, "direct");
}

TEST(Proxy, HttpsIsTunnelledWithConnect) {
    Server proxy([](const Seen&) { return Reply{http::status::forbidden, ""}; });
    auto options = fast_retries(0);
    options.proxy = "http://user:p%40ss@127.0.0.1:" + proxy.url().substr(proxy.url().rfind(':') + 1);
    try {
        HttpClient(options).get("https://example.invalid/");
        FAIL() << "expected the refused tunnel to be reported";
    } catch (const std::runtime_error& e) {
        EXPECT_NE(std::string(e.what()).find("refused the tunnel"), std::string::npos);
    }
    const Seen seen = proxy.requests().front();
    EXPECT_EQ(seen.method, "CONNECT");
    EXPECT_EQ(seen.target, "example.invalid:443");
    EXPECT_EQ(seen.header("Proxy-Authorization"), "Basic dXNlcjpwQHNz");
}

TEST(Proxy, HttpsProxyUrlsAreRejected) {
    auto options = fast_retries(0);
    options.proxy = "https://proxy.example:3128";
    EXPECT_THROW(HttpClient(options).get("http://example.invalid/"), std::invalid_argument);
}
