#include "fake_oauth.hpp"
#include "gtest/gtest.h"

#include <nlohmann/json.hpp>

#include "ccppoauth2/sso_provider.hpp"

namespace {

std::string make_id_token(const nlohmann::json& claims) {
    return "e30." + detail::base64_url_encode(claims.dump()) + ".sig";
}

std::string token_json(const std::string& access, int expires_in, const std::string& refresh = "",
                       const std::string& id_token = "") {
    nlohmann::json j = {{"access_token", access}, {"token_type", "Bearer"}, {"expires_in", expires_in}};
    if (!refresh.empty()) j["refresh_token"] = refresh;
    if (!id_token.empty()) j["id_token"] = id_token;
    return j.dump();
}

SsoOptions make_sso_options(const std::string& token_url, std::shared_ptr<SecretStore> store) {
    SsoOptions o;
    o.flow = make_options(token_url);
    o.store = std::move(store);
    o.service = "ccppoauth2-test";
    return o;
}

// Plays the browser for one interactive login.
void arm_browser(SsoOptions& o, FakeBrowser& browser) {
    o.flow.open_browser = browser.launcher([](const auto& p) { return "code=c&state=" + p.at("state"); });
}

// Fails the test if a browser is opened at all.
void forbid_browser(SsoOptions& o) {
    o.flow.open_browser = [](const std::string&) { throw std::runtime_error("browser must not be opened"); };
}

const nlohmann::json kClaims = {{"sub", "user-42"}, {"name", "Ada Lovelace"}, {"email", "ada@example.test"}};

}  // namespace

TEST(SecretStore, MemoryRoundTrip) {
    MemorySecretStore store;
    EXPECT_FALSE(store.get("svc", "acct").has_value());
    store.set("svc", "acct", "one");
    store.set("svc", "acct", "two");
    EXPECT_EQ(store.get("svc", "acct").value_or(""), "two");
    EXPECT_FALSE(store.get("svc", "other").has_value());
    store.remove("svc", "acct");
    store.remove("svc", "acct");  // removing twice is fine
    EXPECT_FALSE(store.get("svc", "acct").has_value());
}

// Talks to the real OS credential store (Credential Manager / Keychain / Secret Service).
TEST(SecretStore, OsStoreRoundTripWithValueLargerThanOneCredential) {
    if (!os_secret_store_available()) GTEST_SKIP() << "no OS credential store backend in this build";

    const std::string service = "ccppoauth2-unit-test";
    const std::string account = "round-trip";
    std::shared_ptr<SecretStore> store = make_os_secret_store();

    std::string big;
    for (int i = 0; big.size() < 7000; ++i) big += "chunk-" + std::to_string(i) + "-\xC3\xA9;";  // non-ASCII too
    try {
        store->set(service, account, big);
        EXPECT_EQ(store->get(service, account).value_or(""), big);

        store->set(service, account, "short");  // shrinking must not leave stale chunks behind
        EXPECT_EQ(store->get(service, account).value_or(""), "short");

        store->remove(service, account);
        EXPECT_FALSE(store->get(service, account).has_value());
    } catch (const SecretStoreError& e) {
        try { store->remove(service, account); } catch (...) {}
        GTEST_SKIP() << "credential store unusable here (headless?): " << e.what();
    }
}

TEST(Sso, SignInIsPersistedAndASecondProviderNeedsNoBrowser) {
    auto store = std::make_shared<MemorySecretStore>();

    {
        FakeTokenServer server(http::status::ok, token_json("at-1", 3600, "rt-1", make_id_token(kClaims)));
        FakeBrowser browser;
        auto options = make_sso_options(server.url(), store);
        arm_browser(options, browser);

        SsoProvider sso(options);
        EXPECT_FALSE(sso.has_stored_session());
        const User user = sso.get_user();
        EXPECT_EQ(user.subject, "user-42");
        EXPECT_EQ(user.name, "Ada Lovelace");
        EXPECT_EQ(user.email, "ada@example.test");
        EXPECT_EQ(user.access_token, "at-1");
        EXPECT_FALSE(user.access_token_expired());
        EXPECT_TRUE(sso.has_stored_session());
    }

    // "Next run of the program": a new provider, a dead token endpoint, no browser.
    auto options = make_sso_options("http://127.0.0.1:1/token", store);
    forbid_browser(options);
    SsoProvider again(options);
    const auto user = again.try_get_user();
    ASSERT_TRUE(user.has_value());
    EXPECT_EQ(user->subject, "user-42");
    EXPECT_EQ(user->email, "ada@example.test");
    EXPECT_EQ(user->access_token, "at-1");
    EXPECT_EQ(user->refresh_token.value_or(""), "rt-1");
}

TEST(Sso, ExpiredAccessTokenIsRefreshedSilently) {
    auto store = std::make_shared<MemorySecretStore>();
    {
        FakeTokenServer server(http::status::ok, token_json("at-old", 0, "rt-1", make_id_token(kClaims)));
        FakeBrowser browser;
        auto options = make_sso_options(server.url(), store);
        arm_browser(options, browser);
        SsoProvider(options).sign_in();  // expires_in 0: already expired when saved
    }

    // The reply rotates the refresh token and omits the id_token; the old id_token (identity) must survive.
    FakeTokenServer refresh_server(http::status::ok, token_json("at-new", 3600, "rt-2"));
    auto options = make_sso_options(refresh_server.url(), store);
    forbid_browser(options);
    SsoProvider sso(options);

    const auto user = sso.try_get_user();
    ASSERT_TRUE(user.has_value());
    EXPECT_EQ(user->access_token, "at-new");
    EXPECT_EQ(user->refresh_token.value_or(""), "rt-2");
    EXPECT_EQ(user->subject, "user-42");

    const auto form = refresh_server.posted_form();
    EXPECT_EQ(form.at("grant_type"), "refresh_token");
    EXPECT_EQ(form.at("refresh_token"), "rt-1");
    EXPECT_EQ(form.at("client_id"), "client-123");

    // The rotated token was saved: a third provider sees it without any request.
    auto options2 = make_sso_options("http://127.0.0.1:1/token", store);
    forbid_browser(options2);
    const auto persisted = SsoProvider(options2).try_get_user();
    ASSERT_TRUE(persisted.has_value());
    EXPECT_EQ(persisted->access_token, "at-new");
    EXPECT_EQ(persisted->refresh_token.value_or(""), "rt-2");
}

TEST(Sso, RejectedRefreshTokenDropsTheSession) {
    auto store = std::make_shared<MemorySecretStore>();
    {
        FakeTokenServer server(http::status::ok, token_json("at-old", 0, "rt-1", make_id_token(kClaims)));
        FakeBrowser browser;
        auto options = make_sso_options(server.url(), store);
        arm_browser(options, browser);
        SsoProvider(options).sign_in();
    }

    FakeTokenServer refresh_server(http::status::bad_request, R"({"error":"invalid_grant"})");
    auto options = make_sso_options(refresh_server.url(), store);
    forbid_browser(options);
    SsoProvider sso(options);
    EXPECT_FALSE(sso.try_get_user().has_value());
    EXPECT_FALSE(sso.has_stored_session());
}

TEST(Sso, TransientServerErrorKeepsTheSession) {
    auto store = std::make_shared<MemorySecretStore>();
    {
        FakeTokenServer server(http::status::ok, token_json("at-old", 0, "rt-1", make_id_token(kClaims)));
        FakeBrowser browser;
        auto options = make_sso_options(server.url(), store);
        arm_browser(options, browser);
        SsoProvider(options).sign_in();
    }

    FakeTokenServer refresh_server(http::status::service_unavailable, R"({"error":"temporarily_unavailable"})");
    auto options = make_sso_options(refresh_server.url(), store);
    forbid_browser(options);
    SsoProvider sso(options);
    EXPECT_THROW(sso.try_get_user(), OAuthError);
    EXPECT_TRUE(sso.has_stored_session());
}

TEST(Sso, SignOutForgetsTheSession) {
    auto store = std::make_shared<MemorySecretStore>();
    FakeTokenServer server(http::status::ok, token_json("at-1", 3600, "rt-1", make_id_token(kClaims)));
    FakeBrowser browser;
    auto options = make_sso_options(server.url(), store);
    arm_browser(options, browser);

    SsoProvider sso(options);
    sso.sign_in();
    sso.sign_out();
    EXPECT_FALSE(sso.has_stored_session());
    EXPECT_FALSE(sso.try_get_user().has_value());
    EXPECT_FALSE(store->get(sso.service(), sso.account()).has_value());
}

TEST(Sso, DifferentClientsDoNotShareASession) {
    auto store = std::make_shared<MemorySecretStore>();
    FakeTokenServer server(http::status::ok, token_json("at-1", 3600, "rt-1", make_id_token(kClaims)));
    FakeBrowser browser;
    auto options = make_sso_options(server.url(), store);
    arm_browser(options, browser);
    SsoProvider(options).sign_in();

    auto other = make_sso_options("http://127.0.0.1:1/token", store);
    other.flow.config.client_id = "another-client";
    forbid_browser(other);
    EXPECT_FALSE(SsoProvider(other).try_get_user().has_value());
}
