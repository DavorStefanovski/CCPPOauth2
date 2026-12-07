// SsoProvider together with the OIDC features: validation, revocation, device login, concurrent refresh.
#include "fake_oauth.hpp"
#include "fake_server.hpp"
#include "gtest/gtest.h"
#include "test_keys.hpp"

#include "ccppoauth2/jwt.hpp"
#include "ccppoauth2/sso_provider.hpp"

using fake::Reply;
using fake::Seen;
using fake::Server;

namespace {

const std::string kIssuer = "https://idp.example.test";

std::int64_t now_s() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

Reply json_reply(const nlohmann::json& j, http::status status = http::status::ok) {
    Reply r;
    r.status = status;
    r.body = j.dump();
    return r;
}

const testkeys::Key& key() { static const testkeys::Key k = testkeys::make_rsa("k1"); return k; }
const testkeys::Key& rogue_key() { static const testkeys::Key k = testkeys::make_rsa("k1"); return k; }

std::string id_token(const testkeys::Key& k, const std::string& nonce = {}, const std::string& sub = "user-42") {
    nlohmann::json c = {{"iss", kIssuer}, {"aud", "client-123"}, {"sub", sub}, {"name", "Ada Lovelace"},
                        {"email", "ada@example.test"}, {"iat", now_s()}, {"exp", now_s() + 300}};
    if (!nonce.empty()) c["nonce"] = nonce;
    return sign_jwt({{"kid", k.jwk.at("kid")}}, c, k.alg, k.pem);
}

SsoOptions sso_options(const Server& idp, std::shared_ptr<SecretStore> store) {
    SsoOptions o;
    o.flow = make_options(idp.url("/token"));
    o.flow.config.issuer = kIssuer;
    o.flow.config.jwks_uri = idp.url("/jwks");
    o.flow.config.revocation_endpoint = idp.url("/revoke");
    o.flow.config.userinfo_endpoint = idp.url("/userinfo");
    o.flow.config.end_session_endpoint = idp.url("/logout");
    o.store = std::move(store);
    o.service = "ccppoauth2-test";
    return o;
}

void arm_browser(SsoOptions& o, FakeBrowser& browser) {
    o.flow.open_browser = browser.launcher([](const auto& p) { return "code=c&state=" + p.at("state"); });
}

void forbid_browser(SsoOptions& o) {
    o.flow.open_browser = [](const std::string&) { throw std::runtime_error("browser must not be opened"); };
}

// Standard provider: JWKS, a token endpoint whose id_token echoes the browser's nonce, plus bookkeeping.
struct Provider {
    FakeBrowser browser;
    std::atomic<int> revokes{0};
    std::atomic<int> refreshes{0};
    int expires_in = 3600;
    std::function<Reply(const Seen&)> token_endpoint;
    Server server{[this](const Seen& r) {
        if (r.target == "/jwks") return json_reply(testkeys::jwks_of({key()}));
        if (r.target == "/revoke") { ++revokes; return Reply{revoke_status, ""}; }
        if (r.target == "/userinfo") return json_reply({{"sub", userinfo_sub}, {"email", "ada@example.test"}});
        if (r.target == "/token") {
            if (token_endpoint) return token_endpoint(r);
            const auto form = r.form();
            if (form.at("grant_type") == "refresh_token") ++refreshes;
            return json_reply({{"access_token", "at-1"}, {"token_type", "Bearer"}, {"expires_in", expires_in},
                               {"refresh_token", "rt-1"}, {"id_token", id_token(key(), browser.auth_params.at("nonce"))}});
        }
        return Reply{http::status::not_found};
    }};
    http::status revoke_status = http::status::ok;
    std::string userinfo_sub = "user-42";
};

}  // namespace

TEST(SsoOidc, ValidatedLoginMarksTheUserVerifiedAndSurvivesARestart) {
    auto store = std::make_shared<MemorySecretStore>();
    Provider idp;
    {
        auto options = sso_options(idp.server, store);
        arm_browser(options, idp.browser);
        const User user = SsoProvider(options).get_user();
        EXPECT_TRUE(user.id_token_verified);
        EXPECT_EQ(user.subject, "user-42");
    }
    auto options = sso_options(idp.server, store);
    forbid_browser(options);
    const auto user = SsoProvider(options).try_get_user();
    ASSERT_TRUE(user.has_value());
    EXPECT_TRUE(user->id_token_verified);  // the verified claims were persisted, not re-derived from the stale token
    EXPECT_EQ(user->email, "ada@example.test");
}

TEST(SsoOidc, WithoutAnIssuerTheUserIsNotMarkedVerified) {
    auto store = std::make_shared<MemorySecretStore>();
    FakeTokenServer token_server(http::status::ok,
                                 R"({"access_token":"a","token_type":"Bearer","expires_in":3600,"id_token":")" + id_token(key()) + R"("})");
    FakeBrowser browser;
    SsoOptions options;
    options.flow = make_options(token_server.url());
    options.store = store;
    arm_browser(options, browser);
    const User user = SsoProvider(options).sign_in();
    EXPECT_FALSE(user.id_token_verified);
    EXPECT_EQ(user.subject, "user-42");  // decoded, but flagged as unverified
}

TEST(SsoOidc, SignOutRevokesTheRefreshToken) {
    auto store = std::make_shared<MemorySecretStore>();
    Provider idp;
    auto options = sso_options(idp.server, store);
    arm_browser(options, idp.browser);
    SsoProvider sso(options);
    sso.sign_in();

    EXPECT_TRUE(sso.sign_out());
    EXPECT_EQ(idp.revokes, 1);
    EXPECT_FALSE(sso.has_stored_session());
    for (const auto& r : idp.server.requests()) {
        if (r.target != "/revoke") continue;
        EXPECT_EQ(r.form().at("token"), "rt-1");
        EXPECT_EQ(r.form().at("token_type_hint"), "refresh_token");
    }
}

TEST(SsoOidc, SignOutStillForgetsLocallyWhenRevocationFails) {
    auto store = std::make_shared<MemorySecretStore>();
    Provider idp;
    idp.revoke_status = http::status::internal_server_error;
    auto options = sso_options(idp.server, store);
    arm_browser(options, idp.browser);
    SsoProvider sso(options);
    sso.sign_in();

    EXPECT_FALSE(sso.sign_out());  // reports that revocation did not happen
    EXPECT_FALSE(sso.has_stored_session());
    EXPECT_FALSE(store->get(sso.service(), sso.account()).has_value());
}

TEST(SsoOidc, SignOutWithRevocationDisabledMakesNoRequest) {
    auto store = std::make_shared<MemorySecretStore>();
    Provider idp;
    auto options = sso_options(idp.server, store);
    options.revoke_on_sign_out = false;
    arm_browser(options, idp.browser);
    SsoProvider sso(options);
    sso.sign_in();
    EXPECT_TRUE(sso.sign_out());
    EXPECT_EQ(idp.revokes, 0);
}

TEST(SsoOidc, DeviceCodeLoginIsPersistedLikeABrowserLogin) {
    auto store = std::make_shared<MemorySecretStore>();
    std::atomic<int> polls{0};
    Server idp([&](const Seen& r) {
        if (r.target == "/device") {
            return json_reply({{"device_code", "dev-1"}, {"user_code", "ABCD-EFGH"}, {"verification_uri", "https://idp.example.test/device"},
                               {"expires_in", 600}, {"interval", 5}});
        }
        if (r.target == "/jwks") return json_reply(testkeys::jwks_of({key()}));
        if (++polls == 1) return json_reply({{"error", "authorization_pending"}}, http::status::bad_request);
        return json_reply({{"access_token", "at-dev"}, {"token_type", "Bearer"}, {"expires_in", 3600},
                           {"refresh_token", "rt-dev"}, {"id_token", id_token(key())}});
    });

    auto options = sso_options(idp, store);
    options.flow.config.device_authorization_endpoint = idp.url("/device");
    options.login_method = LoginMethod::DeviceCode;
    options.device_sleep = [](std::chrono::seconds) {};
    std::string shown_code;
    options.show_device_code = [&](const DeviceAuthorization& a) { shown_code = a.user_code; };
    forbid_browser(options);

    const User user = SsoProvider(options).get_user();
    EXPECT_EQ(shown_code, "ABCD-EFGH");
    EXPECT_EQ(user.access_token, "at-dev");
    EXPECT_TRUE(user.id_token_verified);  // validated without a nonce

    auto again = sso_options(idp, store);
    forbid_browser(again);
    EXPECT_EQ(SsoProvider(again).try_get_user()->refresh_token.value_or(""), "rt-dev");
}

TEST(SsoOidc, ARefreshedIdTokenIsValidatedToo) {
    auto store = std::make_shared<MemorySecretStore>();
    Provider idp;
    idp.expires_in = 0;  // every access token is already expired
    {
        auto options = sso_options(idp.server, store);
        arm_browser(options, idp.browser);
        SsoProvider(options).sign_in();
    }

    // The provider now answers refreshes with an id_token signed by an unknown party.
    idp.token_endpoint = [](const Seen&) {
        return json_reply({{"access_token", "at-2"}, {"token_type", "Bearer"}, {"expires_in", 3600}, {"id_token", id_token(rogue_key())}});
    };
    auto options = sso_options(idp.server, store);
    forbid_browser(options);
    SsoProvider sso(options);
    EXPECT_THROW(sso.try_get_user(), JwtError);
    EXPECT_TRUE(sso.has_stored_session());  // the stored session was left alone

    // A properly signed one is accepted and replaces the stored identity.
    idp.token_endpoint = [](const Seen&) {
        return json_reply({{"access_token", "at-3"}, {"token_type", "Bearer"}, {"expires_in", 3600}, {"id_token", id_token(key(), "", "user-42")}});
    };
    const auto user = SsoProvider(options).try_get_user();
    ASSERT_TRUE(user.has_value());
    EXPECT_EQ(user->access_token, "at-3");
    EXPECT_TRUE(user->id_token_verified);
    EXPECT_EQ(user->refresh_token.value_or(""), "rt-1");  // kept: the reply carried no new one
}

TEST(SsoOidc, TwoProvidersSharingASessionRedeemTheRefreshTokenOnlyOnce) {
    auto store = std::make_shared<MemorySecretStore>();
    Provider idp;
    idp.expires_in = 0;
    {
        auto options = sso_options(idp.server, store);
        arm_browser(options, idp.browser);
        SsoProvider(options).sign_in();  // stores rt-1 with an already expired access token
    }

    // A rotating provider: rt-1 works exactly once. A second redemption would be invalid_grant,
    // which would wipe the session of whoever lost the race.
    std::atomic<int> redemptions{0};
    idp.token_endpoint = [&](const Seen& r) {
        const auto form = r.form();
        if (form.at("refresh_token") != "rt-1" || ++redemptions > 1) {
            return json_reply({{"error", "invalid_grant"}}, http::status::bad_request);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));  // keep the other thread waiting on the lock
        return json_reply({{"access_token", "at-rotated"}, {"token_type", "Bearer"}, {"expires_in", 3600}, {"refresh_token", "rt-2"}});
    };

    auto a = sso_options(idp.server, store);
    auto b = sso_options(idp.server, store);
    forbid_browser(a);
    forbid_browser(b);
    SsoProvider first(a), second(b);

    std::optional<User> user_a, user_b;
    std::exception_ptr error_a, error_b;
    std::thread ta([&] { try { user_a = first.try_get_user(); } catch (...) { error_a = std::current_exception(); } });
    std::thread tb([&] { try { user_b = second.try_get_user(); } catch (...) { error_b = std::current_exception(); } });
    ta.join();
    tb.join();

    EXPECT_FALSE(error_a);
    EXPECT_FALSE(error_b);
    ASSERT_TRUE(user_a.has_value());
    ASSERT_TRUE(user_b.has_value());
    EXPECT_EQ(user_a->access_token, "at-rotated");
    EXPECT_EQ(user_b->access_token, "at-rotated");
    EXPECT_EQ(redemptions, 1);
    EXPECT_TRUE(first.has_stored_session());
}

TEST(SsoOidc, FetchUserInfoChecksTheSubjectAgainstTheVerifiedIdToken) {
    auto store = std::make_shared<MemorySecretStore>();
    Provider idp;
    auto options = sso_options(idp.server, store);
    arm_browser(options, idp.browser);
    SsoProvider sso(options);

    EXPECT_EQ(sso.fetch_user_info().at("email"), "ada@example.test");
    idp.userinfo_sub = "someone-else";
    EXPECT_THROW(sso.fetch_user_info(), std::runtime_error);
}

TEST(SsoOidc, EndSessionUrlCarriesTheStoredIdToken) {
    auto store = std::make_shared<MemorySecretStore>();
    Provider idp;
    auto options = sso_options(idp.server, store);
    arm_browser(options, idp.browser);
    SsoProvider sso(options);
    EXPECT_FALSE(sso.end_session_url().has_value());  // nobody signed in yet

    const User user = sso.get_user();
    const auto url = sso.end_session_url("https://app.example/bye");
    ASSERT_TRUE(url.has_value());
    EXPECT_NE(url->find(idp.server.url("/logout") + "?id_token_hint=" + *user.id_token), std::string::npos);
    EXPECT_NE(url->find("post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Fbye"), std::string::npos);
}
