#include "fake_oauth.hpp"
#include "gtest/gtest.h"


TEST(Pkce, S256MatchesRfc7636AppendixB) {
    EXPECT_EQ(generate_code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
              "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
}

TEST(Pkce, AuthorizationUrlEncodesScopeDelimiter) {
    OAuthConfig c;
    c.client_id = "id";
    c.authorization_endpoint = "https://a.test/auth";
    c.redirect_uri = "http://127.0.0.1:1/cb";
    const auto req = build_authorization_request(c, {"openid", "email"});
    EXPECT_NE(req.authorization_url.find("scope=openid%20email"), std::string::npos);
    EXPECT_EQ(req.authorization_url.find(' '), std::string::npos);
    EXPECT_EQ(req.code_verifier.size(), 43u);
}

TEST(PkceFlow, FullLoginExchangesCodeWithVerifier) {
    FakeTokenServer token_server(http::status::ok,
                                 R"({"access_token":"at-1","token_type":"Bearer","expires_in":3600,"refresh_token":"rt-1"})");
    FakeBrowser browser;
    auto options = make_options(token_server.url());
    options.extra_authorization_params = {{"prompt", "consent"}};
    options.open_browser = browser.launcher([](const auto& p) { return "code=the-code&state=" + p.at("state"); });

    const TokenResponse token = run_pkce_login(options);
    EXPECT_EQ(token.access_token, "at-1");
    EXPECT_EQ(token.token_type, "Bearer");
    EXPECT_EQ(token.expires_in, 3600);
    EXPECT_EQ(token.refresh_token.value_or(""), "rt-1");

    // What the browser saw.
    EXPECT_EQ(browser.auth_params.at("response_type"), "code");
    EXPECT_EQ(browser.auth_params.at("client_id"), "client-123");
    EXPECT_EQ(browser.auth_params.at("code_challenge_method"), "S256");
    EXPECT_EQ(browser.auth_params.at("scope"), "openid email");
    EXPECT_EQ(browser.auth_params.at("prompt"), "consent");

    // What the token endpoint saw: the verifier must hash to the challenge sent earlier.
    const auto form = token_server.posted_form();
    EXPECT_EQ(form.at("grant_type"), "authorization_code");
    EXPECT_EQ(form.at("code"), "the-code");
    EXPECT_EQ(form.at("redirect_uri"), browser.auth_params.at("redirect_uri"));
    EXPECT_EQ(generate_code_challenge(form.at("code_verifier")), browser.auth_params.at("code_challenge"));
    EXPECT_EQ(form.count("client_secret"), 0u);
}

TEST(PkceFlow, UserDenialSurfacesAsOAuthError) {
    FakeTokenServer token_server(http::status::ok, "{}");
    FakeBrowser browser;
    auto options = make_options(token_server.url());
    options.open_browser = browser.launcher([](const auto& p) {
        return "error=access_denied&error_description=User%20said%20no&state=" + p.at("state");
    });
    try {
        run_pkce_login(options);
        FAIL() << "expected OAuthError";
    } catch (const OAuthError& e) {
        EXPECT_EQ(e.error(), "access_denied");
        EXPECT_EQ(e.description(), "User said no");
    }
}

TEST(PkceFlow, StateMismatchIsRejectedBeforeTokenExchange) {
    FakeTokenServer token_server(http::status::ok, "{}");
    FakeBrowser browser;
    auto options = make_options(token_server.url());
    options.open_browser = browser.launcher([](const auto&) { return std::string("code=c&state=forged"); });
    EXPECT_THROW(run_pkce_login(options), std::runtime_error);
}

TEST(PkceFlow, TokenEndpointErrorSurfacesAsOAuthError) {
    FakeTokenServer token_server(http::status::bad_request,
                                 R"({"error":"invalid_grant","error_description":"Code was already redeemed"})");
    FakeBrowser browser;
    auto options = make_options(token_server.url());
    options.open_browser = browser.launcher([](const auto& p) { return "code=c&state=" + p.at("state"); });
    try {
        run_pkce_login(options);
        FAIL() << "expected OAuthError";
    } catch (const OAuthError& e) {
        EXPECT_EQ(e.error(), "invalid_grant");
    }
}
