#include "fake_oauth.hpp"
#include "fake_server.hpp"
#include "gtest/gtest.h"
#include "test_keys.hpp"

#include "ccppoauth2/device_flow.hpp"
#include "ccppoauth2/discovery.hpp"
#include "ccppoauth2/endpoints.hpp"
#include "ccppoauth2/jwt.hpp"

using fake::Reply;
using fake::Seen;
using fake::Server;
using testkeys::Key;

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

nlohmann::json good_claims(const std::string& nonce = {}) {
    nlohmann::json c = {{"iss", kIssuer}, {"aud", "client-123"}, {"sub", "user-42"}, {"name", "Ada Lovelace"},
                        {"email", "ada@example.test"}, {"iat", now_s()}, {"exp", now_s() + 300}};
    if (!nonce.empty()) c["nonce"] = nonce;
    return c;
}

std::string sign(const Key& key, const nlohmann::json& claims) {
    return sign_jwt({{"kid", key.jwk.at("kid")}}, claims, key.alg, key.pem);
}

// RSA keygen is slow; make the keys once.
const Key& rsa_key() { static const Key k = testkeys::make_rsa("rsa-1"); return k; }
const Key& other_rsa_key() { static const Key k = testkeys::make_rsa("rsa-1"); return k; }  // same kid, different key
const Key& ec_key() { static const Key k = testkeys::make_ec("ec-1"); return k; }

std::string tamper_payload(const std::string& jwt, const nlohmann::json& new_claims) {
    const auto d1 = jwt.find('.');
    const auto d2 = jwt.find('.', d1 + 1);
    return jwt.substr(0, d1 + 1) + detail::base64_url_encode(new_claims.dump()) + jwt.substr(d2);
}

OAuthConfig oidc_config(const Server& idp) {
    OAuthConfig c;
    c.client_id = "client-123";
    c.authorization_endpoint = "https://idp.example.test/authorize";
    c.token_endpoint = idp.url("/token");
    c.issuer = kIssuer;
    c.jwks_uri = idp.url("/jwks");
    return c;
}

}  // namespace

//----------------------------------------------------------------------
// JWT
//----------------------------------------------------------------------

TEST(Jwt, Rs256RoundTrip) {
    const auto jwks = Jwks::parse(testkeys::jwks_of({rsa_key()}));
    const auto token = sign(rsa_key(), good_claims());
    EXPECT_EQ(verify_jwt_signature(token, jwks).at("sub"), "user-42");
}

TEST(Jwt, Es256RoundTrip) {
    const auto jwks = Jwks::parse(testkeys::jwks_of({ec_key()}));
    const auto token = sign(ec_key(), good_claims());
    EXPECT_EQ(verify_jwt_signature(token, jwks).at("sub"), "user-42");
}

TEST(Jwt, Ps256RoundTrip) {
    const Key key = testkeys::make_rsa("pss-1", "PS256");
    const auto jwks = Jwks::parse(testkeys::jwks_of({key}));
    EXPECT_EQ(verify_jwt_signature(sign(key, good_claims()), jwks).at("sub"), "user-42");
}

TEST(Jwt, TamperedPayloadIsRejected) {
    const auto jwks = Jwks::parse(testkeys::jwks_of({rsa_key()}));
    auto forged = good_claims();
    forged["sub"] = "admin";
    EXPECT_THROW(verify_jwt_signature(tamper_payload(sign(rsa_key(), good_claims()), forged), jwks), JwtError);
}

TEST(Jwt, SignatureFromAnotherKeyWithTheSameKidIsRejected) {
    const auto jwks = Jwks::parse(testkeys::jwks_of({rsa_key()}));
    EXPECT_THROW(verify_jwt_signature(sign(other_rsa_key(), good_claims()), jwks), JwtError);
}

TEST(Jwt, AlgNoneIsRejected) {
    const auto jwks = Jwks::parse(testkeys::jwks_of({rsa_key()}));
    const std::string token = detail::base64_url_encode(R"({"alg":"none","kid":"rsa-1"})") + "." +
                              detail::base64_url_encode(good_claims().dump()) + ".";
    EXPECT_THROW(verify_jwt_signature(token, jwks), JwtError);
}

TEST(Jwt, HmacConfusionWithThePublicKeyIsRejected) {
    // The classic attack: sign HS256 with the (public) key material and hope the verifier treats it as a secret.
    const auto jwks = Jwks::parse(testkeys::jwks_of({rsa_key()}));
    const std::string header = detail::base64_url_encode(R"({"alg":"HS256","kid":"rsa-1"})");
    const std::string token = header + "." + detail::base64_url_encode(good_claims().dump()) + "." + detail::base64_url_encode("x");
    EXPECT_THROW(verify_jwt_signature(token, jwks), JwtError);
}

TEST(Jwt, AlgorithmMustFitTheKeyType) {
    // An RSA key must not verify an ES256 token, and vice versa.
    const auto jwks = Jwks::parse(testkeys::jwks_of({rsa_key()}));
    const Key ec = testkeys::make_ec("rsa-1");  // claims the RSA key's kid
    EXPECT_THROW(verify_jwt_signature(sign(ec, good_claims()), jwks), JwtError);
}

TEST(Jwt, UnknownKidIsReportedAsSuch) {
    const auto jwks = Jwks::parse(testkeys::jwks_of({rsa_key()}));
    EXPECT_THROW(verify_jwt_signature(sign(ec_key(), good_claims()), jwks), JwtUnknownKeyError);
}

TEST(Jwt, ShortRsaKeysAreRefused) {
    const auto short_key = []() {
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(EVP_RSA_gen(1024), EVP_PKEY_free);
        BIGNUM *n = nullptr, *e = nullptr;
        EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_RSA_N, &n);
        EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_RSA_E, &e);
        Key k;
        k.alg = "RS256";
        k.pem = testkeys::private_pem(pkey.get());
        k.jwk = {{"kty", "RSA"}, {"kid", "short"}, {"n", testkeys::b64u_bn(n)}, {"e", testkeys::b64u_bn(e)}};
        BN_free(n);
        BN_free(e);
        return k;
    }();
    const auto jwks = Jwks::parse(testkeys::jwks_of({short_key}));
    EXPECT_THROW(verify_jwt_signature(sign(short_key, good_claims()), jwks), JwtError);
}

//----------------------------------------------------------------------
// ID token claims
//----------------------------------------------------------------------

TEST(IdTokenClaims, ValidTokenPasses) {
    IdTokenRules rules{kIssuer, "client-123", "n-1"};
    EXPECT_NO_THROW(check_id_token_claims(good_claims("n-1"), rules));
}

TEST(IdTokenClaims, EachViolationIsCaught) {
    IdTokenRules rules{kIssuer, "client-123", "n-1"};

    auto wrong_iss = good_claims("n-1");
    wrong_iss["iss"] = "https://evil.example";
    EXPECT_THROW(check_id_token_claims(wrong_iss, rules), JwtError);

    auto wrong_aud = good_claims("n-1");
    wrong_aud["aud"] = "someone-else";
    EXPECT_THROW(check_id_token_claims(wrong_aud, rules), JwtError);

    auto expired = good_claims("n-1");
    expired["exp"] = now_s() - 3600;
    EXPECT_THROW(check_id_token_claims(expired, rules), JwtError);

    auto no_exp = good_claims("n-1");
    no_exp.erase("exp");
    EXPECT_THROW(check_id_token_claims(no_exp, rules), JwtError);

    auto future = good_claims("n-1");
    future["iat"] = now_s() + 3600;
    EXPECT_THROW(check_id_token_claims(future, rules), JwtError);

    EXPECT_THROW(check_id_token_claims(good_claims("replayed"), rules), JwtError);
    EXPECT_THROW(check_id_token_claims(good_claims(), rules), JwtError);  // nonce expected but absent
}

TEST(IdTokenClaims, MultipleAudiencesNeedAzp) {
    IdTokenRules rules{kIssuer, "client-123", ""};
    auto c = good_claims();
    c["aud"] = {"client-123", "other-api"};
    EXPECT_THROW(check_id_token_claims(c, rules), JwtError);
    c["azp"] = "client-123";
    EXPECT_NO_THROW(check_id_token_claims(c, rules));
}

TEST(IdTokenClaims, ClockSkewWithinLeewayIsTolerated) {
    IdTokenRules rules{kIssuer, "client-123", ""};
    auto c = good_claims();
    c["exp"] = now_s() - 30;
    EXPECT_NO_THROW(check_id_token_claims(c, rules));  // default leeway 120 s
    rules.leeway = std::chrono::seconds(0);
    EXPECT_THROW(check_id_token_claims(c, rules), JwtError);
}

//----------------------------------------------------------------------
// IdTokenVerifier
//----------------------------------------------------------------------

TEST(IdTokenVerifier, RefetchesTheKeySetWhenTheProviderRotatesKeys) {
    std::atomic<int> jwks_requests{0};
    std::vector<Key> published{rsa_key()};
    std::mutex m;
    Server idp([&](const Seen& r) {
        if (r.target != "/jwks") return Reply{http::status::not_found};
        ++jwks_requests;
        std::lock_guard<std::mutex> lock(m);
        return json_reply(testkeys::jwks_of(published));
    });
    OAuthConfig c;
    c.client_id = "client-123";
    c.issuer = kIssuer;
    c.jwks_uri = idp.url("/jwks");
    IdTokenVerifier verifier(c, {}, std::chrono::seconds(0));

    EXPECT_EQ(verifier.verify(sign(rsa_key(), good_claims())).at("sub"), "user-42");
    EXPECT_EQ(verifier.verify(sign(rsa_key(), good_claims())).at("sub"), "user-42");
    EXPECT_EQ(jwks_requests, 1);  // cached

    {
        std::lock_guard<std::mutex> lock(m);
        published = {rsa_key(), ec_key()};  // provider adds a key
    }
    EXPECT_EQ(verifier.verify(sign(ec_key(), good_claims())).at("sub"), "user-42");
    EXPECT_EQ(jwks_requests, 2);
}

TEST(IdTokenVerifier, DoesNotHammerTheProviderForUnknownKeys) {
    std::atomic<int> jwks_requests{0};
    Server idp([&](const Seen&) {
        ++jwks_requests;
        return json_reply(testkeys::jwks_of({rsa_key()}));
    });
    OAuthConfig c;
    c.client_id = "client-123";
    c.issuer = kIssuer;
    c.jwks_uri = idp.url("/jwks");
    IdTokenVerifier verifier(c);  // default 10 s cooldown

    EXPECT_THROW(verifier.verify(sign(ec_key(), good_claims())), JwtUnknownKeyError);
    EXPECT_THROW(verifier.verify(sign(ec_key(), good_claims())), JwtUnknownKeyError);
    EXPECT_EQ(jwks_requests, 1);
}

TEST(IdTokenVerifier, NeedsIssuerAndJwksUri) {
    OAuthConfig c;
    c.client_id = "x";
    EXPECT_THROW({ IdTokenVerifier verifier(c); }, std::invalid_argument);
}

//----------------------------------------------------------------------
// Login with validation, iss check, PAR
//----------------------------------------------------------------------

namespace {

// An identity provider with a JWKS and a token endpoint that returns an id_token bound to the browser's nonce.
struct Idp {
    FakeBrowser browser;
    std::function<std::string(const std::string& nonce)> make_id_token;
    Server server{[this](const Seen& r) {
        if (r.target == "/jwks") return json_reply(testkeys::jwks_of({rsa_key()}));
        if (r.target == "/token") {
            return json_reply({{"access_token", "at-1"}, {"token_type", "Bearer"}, {"expires_in", 3600},
                               {"refresh_token", "rt-1"}, {"id_token", make_id_token(browser.auth_params.at("nonce"))}});
        }
        return Reply{http::status::not_found};
    }};

    PkceFlowOptions options() {
        PkceFlowOptions o = make_options(server.url("/token"));
        o.config.issuer = kIssuer;
        o.config.jwks_uri = server.url("/jwks");
        o.open_browser = browser.launcher([](const auto& p) { return "code=c&state=" + p.at("state"); });
        return o;
    }
};

}  // namespace

TEST(IdTokenLogin, ValidatesTheTokenAndBindsItToTheNonce) {
    Idp idp;
    idp.make_id_token = [](const std::string& nonce) { return sign(rsa_key(), good_claims(nonce)); };
    const TokenResponse token = run_pkce_login(idp.options());
    ASSERT_TRUE(token.id_token_claims.has_value());
    EXPECT_EQ(token.id_token_claims->at("sub"), "user-42");
    EXPECT_FALSE(idp.browser.auth_params.at("nonce").empty());
}

TEST(IdTokenLogin, ReplayedTokenWithAnotherNonceIsRejected) {
    Idp idp;
    idp.make_id_token = [](const std::string&) { return sign(rsa_key(), good_claims("captured-from-elsewhere")); };
    EXPECT_THROW(run_pkce_login(idp.options()), JwtError);
}

TEST(IdTokenLogin, ForgedSignatureIsRejected) {
    Idp idp;
    idp.make_id_token = [](const std::string& nonce) { return sign(other_rsa_key(), good_claims(nonce)); };
    EXPECT_THROW(run_pkce_login(idp.options()), JwtError);
}

TEST(IdTokenLogin, OffSkipsValidation) {
    Idp idp;
    idp.make_id_token = [](const std::string&) { return sign(other_rsa_key(), good_claims("whatever")); };
    auto options = idp.options();
    options.id_token_validation = IdTokenValidation::Off;
    const TokenResponse token = run_pkce_login(options);
    EXPECT_FALSE(token.id_token_claims.has_value());
}

TEST(IdTokenLogin, RequiredWithoutIssuerFailsBeforeOpeningABrowser) {
    PkceFlowOptions options = make_options("http://127.0.0.1:1/token");
    options.id_token_validation = IdTokenValidation::Required;
    options.open_browser = [](const std::string&) { FAIL() << "browser must not open"; };
    EXPECT_THROW(run_pkce_login(options), std::invalid_argument);
}

TEST(IdTokenLogin, WithoutIssuerTheTokenIsLeftUnverified) {
    FakeTokenServer token_server(http::status::ok, R"({"access_token":"a","token_type":"Bearer","id_token":"x.y.z"})");
    FakeBrowser browser;
    auto options = make_options(token_server.url());
    options.open_browser = browser.launcher([](const auto& p) { return "code=c&state=" + p.at("state"); });
    const TokenResponse token = run_pkce_login(options);
    EXPECT_FALSE(token.id_token_claims.has_value());
}

TEST(IssuerParameter, MismatchingIssOnTheRedirectIsRejected) {
    FakeTokenServer token_server(http::status::ok, R"({"access_token":"a","token_type":"Bearer"})");
    FakeBrowser browser;
    auto options = make_options(token_server.url());
    options.config.issuer = kIssuer;
    options.open_browser = browser.launcher([](const auto& p) {
        return "code=c&state=" + p.at("state") + "&iss=https%3A%2F%2Fevil.example";
    });
    EXPECT_THROW(run_pkce_login(options), std::runtime_error);
}

TEST(IssuerParameter, MissingIssIsRejectedWhenTheProviderPromisesOne) {
    FakeTokenServer token_server(http::status::ok, R"({"access_token":"a","token_type":"Bearer"})");
    FakeBrowser browser;
    auto options = make_options(token_server.url());
    options.config.issuer = kIssuer;
    options.config.authorization_response_iss_required = true;
    options.open_browser = browser.launcher([](const auto& p) { return "code=c&state=" + p.at("state"); });
    EXPECT_THROW(run_pkce_login(options), std::runtime_error);
}

TEST(IssuerParameter, MatchingIssPasses) {
    FakeTokenServer token_server(http::status::ok, R"({"access_token":"a","token_type":"Bearer"})");
    FakeBrowser browser;
    auto options = make_options(token_server.url());
    options.config.issuer = kIssuer;
    options.config.authorization_response_iss_required = true;
    options.open_browser = browser.launcher([](const auto& p) {
        return "code=c&state=" + p.at("state") + "&iss=" + detail::url_encode(kIssuer);
    });
    EXPECT_EQ(run_pkce_login(options).access_token, "a");
}

TEST(Par, ParametersGoToTheParEndpointAndTheBrowserOnlyGetsARequestUri) {
    Server idp([](const Seen& r) {
        if (r.target == "/par") return json_reply({{"request_uri", "urn:ietf:params:oauth:request_uri:abc"}, {"expires_in", 60}}, http::status::created);
        return json_reply({{"access_token", "at-par"}, {"token_type", "Bearer"}});
    });
    auto options = make_options(idp.url("/token"));
    options.config.pushed_authorization_request_endpoint = idp.url("/par");
    options.config.require_pushed_authorization_requests = true;  // Auto mode switches PAR on
    options.extra_authorization_params = {{"prompt", "login"}};

    std::string opened;
    std::thread redirect;
    options.open_browser = [&](const std::string& url) {
        opened = url;
        const auto par = idp.requests().front().form();
        const std::string target = par.at("redirect_uri") + "?code=c&state=" + par.at("state");
        redirect = std::thread([target] { try { HttpClient().get(target); } catch (...) {} });
    };
    const TokenResponse token = run_pkce_login(options);
    redirect.join();

    EXPECT_EQ(token.access_token, "at-par");
    EXPECT_NE(opened.find("request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc"), std::string::npos);
    EXPECT_NE(opened.find("client_id=client-123"), std::string::npos);
    EXPECT_EQ(opened.find("code_challenge"), std::string::npos);  // not in the front channel any more

    const Seen par = idp.requests().front();
    const auto form = par.form();
    EXPECT_EQ(form.at("code_challenge_method"), "S256");
    EXPECT_EQ(form.at("prompt"), "login");
    EXPECT_EQ(form.at("response_type"), "code");
    EXPECT_EQ(par.body.find("client_id="), par.body.rfind("client_id="));  // exactly one client_id
}

TEST(Par, OnWithoutAnEndpointIsAConfigurationError) {
    PkceFlowOptions options = make_options("http://127.0.0.1:1/token");
    options.pushed_authorization = ParMode::On;
    EXPECT_THROW(run_pkce_login(options), std::invalid_argument);
}

//----------------------------------------------------------------------
// Discovery
//----------------------------------------------------------------------

TEST(Discovery, ReadsMetadataAndBuildsAConfig) {
    std::string issuer;
    Server idp([&](const Seen& r) {
        EXPECT_EQ(r.target, "/.well-known/openid-configuration");
        return json_reply({{"issuer", issuer},
                           {"authorization_endpoint", issuer + "/authorize"},
                           {"token_endpoint", issuer + "/token"},
                           {"jwks_uri", issuer + "/jwks"},
                           {"userinfo_endpoint", issuer + "/userinfo"},
                           {"revocation_endpoint", issuer + "/revoke"},
                           {"end_session_endpoint", issuer + "/logout"},
                           {"code_challenge_methods_supported", {"S256"}},
                           {"token_endpoint_auth_methods_supported", {"client_secret_basic"}},
                           {"authorization_response_iss_parameter_supported", true}});
    });
    issuer = idp.url();

    const OAuthConfig c = discover_config(HttpClient(), issuer + "/", "client-123", "s3cret");  // trailing slash is fine
    EXPECT_EQ(c.issuer, issuer);
    EXPECT_EQ(c.token_endpoint, issuer + "/token");
    EXPECT_EQ(c.jwks_uri, issuer + "/jwks");
    EXPECT_EQ(c.revocation_endpoint, issuer + "/revoke");
    EXPECT_EQ(c.client_auth, ClientAuthMethod::SecretBasic);
    EXPECT_TRUE(c.authorization_response_iss_required);

    EXPECT_EQ(discover_config(HttpClient(), issuer, "pub").client_auth, ClientAuthMethod::None);  // no secret = public client
}

TEST(Discovery, IssuerMismatchIsRejected) {
    Server idp([](const Seen&) { return json_reply({{"issuer", "https://someone-else.example"}}); });
    EXPECT_THROW(discover_provider(HttpClient(), idp.url()), std::runtime_error);
}

TEST(Discovery, ProviderWithoutS256IsRejected) {
    std::string issuer;
    Server idp([&](const Seen&) { return json_reply({{"issuer", issuer}, {"code_challenge_methods_supported", {"plain"}}}); });
    issuer = idp.url();
    EXPECT_THROW(discover_config(HttpClient(), issuer, "c"), std::runtime_error);
}

TEST(Discovery, HttpErrorIsReported) {
    Server idp([](const Seen&) { return Reply{http::status::not_found, "nope"}; });
    EXPECT_THROW(discover_provider(HttpClient(), idp.url()), std::runtime_error);
}

//----------------------------------------------------------------------
// Client authentication
//----------------------------------------------------------------------

TEST(ClientAuth, SecretPostPutsCredentialsInTheBody) {
    Server idp([](const Seen&) { return json_reply({{"access_token", "a"}, {"token_type", "Bearer"}}); });
    OAuthConfig c;
    c.client_id = "client-123";
    c.client_secret = "s3cret";
    c.token_endpoint = idp.url("/token");
    refresh_access_token(HttpClient(), c, "rt");
    const auto form = idp.requests().front().form();
    EXPECT_EQ(form.at("client_id"), "client-123");
    EXPECT_EQ(form.at("client_secret"), "s3cret");
}

TEST(ClientAuth, SecretBasicUsesTheAuthorizationHeaderOnly) {
    Server idp([](const Seen&) { return json_reply({{"access_token", "a"}, {"token_type", "Bearer"}}); });
    OAuthConfig c;
    c.client_id = "client-123";
    c.client_secret = "s3cret";
    c.client_auth = ClientAuthMethod::SecretBasic;
    c.token_endpoint = idp.url("/token");
    refresh_access_token(HttpClient(), c, "rt");
    const Seen seen = idp.requests().front();
    EXPECT_EQ(seen.header("Authorization"), "Basic Y2xpZW50LTEyMzpzM2NyZXQ=");
    EXPECT_EQ(seen.form().count("client_secret"), 0u);
    EXPECT_EQ(seen.form().count("client_id"), 0u);
}

TEST(ClientAuth, SecretBasicFormEncodesSpecialCharactersFirst) {
    Server idp([](const Seen&) { return json_reply({{"access_token", "a"}, {"token_type", "Bearer"}}); });
    OAuthConfig c;
    c.client_id = "cl:1";
    c.client_secret = "s+x";
    c.client_auth = ClientAuthMethod::SecretBasic;
    c.token_endpoint = idp.url("/token");
    refresh_access_token(HttpClient(), c, "rt");
    EXPECT_EQ(idp.requests().front().header("Authorization"), "Basic Y2wlM0ExOnMlMkJ4");
}

TEST(ClientAuth, PublicClientSendsOnlyTheClientId) {
    Server idp([](const Seen&) { return json_reply({{"access_token", "a"}, {"token_type", "Bearer"}}); });
    OAuthConfig c;
    c.client_id = "client-123";
    c.client_auth = ClientAuthMethod::None;
    c.token_endpoint = idp.url("/token");
    refresh_access_token(HttpClient(), c, "rt");
    const Seen seen = idp.requests().front();
    EXPECT_EQ(seen.form().at("client_id"), "client-123");
    EXPECT_TRUE(seen.header("Authorization").empty());
}

TEST(ClientAuth, PrivateKeyJwtSendsASignedAssertion) {
    Server idp([](const Seen&) { return json_reply({{"access_token", "a"}, {"token_type", "Bearer"}}); });
    OAuthConfig c;
    c.client_id = "client-123";
    c.client_auth = ClientAuthMethod::PrivateKeyJwt;
    c.client_private_key_pem = ec_key().pem;
    c.client_assertion_alg = "ES256";
    c.client_key_id = "ec-1";
    c.token_endpoint = idp.url("/token");
    refresh_access_token(HttpClient(), c, "rt");

    const auto form = idp.requests().front().form();
    EXPECT_EQ(form.at("client_assertion_type"), "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
    EXPECT_EQ(form.count("client_secret"), 0u);
    const auto claims = verify_jwt_signature(form.at("client_assertion"), Jwks::parse(testkeys::jwks_of({ec_key()})));
    EXPECT_EQ(claims.at("iss"), "client-123");
    EXPECT_EQ(claims.at("sub"), "client-123");
    EXPECT_EQ(claims.at("aud"), c.token_endpoint);
    EXPECT_GT(claims.at("exp").get<std::int64_t>(), now_s());
    EXPECT_FALSE(claims.at("jti").get<std::string>().empty());
}

TEST(ClientAuth, PrivateKeyJwtAssertionsAreUnique) {
    Server idp([](const Seen&) { return json_reply({{"access_token", "a"}, {"token_type", "Bearer"}}); });
    OAuthConfig c;
    c.client_id = "client-123";
    c.client_auth = ClientAuthMethod::PrivateKeyJwt;
    c.client_private_key_pem = rsa_key().pem;
    c.token_endpoint = idp.url("/token");
    refresh_access_token(HttpClient(), c, "rt");
    refresh_access_token(HttpClient(), c, "rt");
    const auto reqs = idp.requests();
    EXPECT_NE(reqs[0].form().at("client_assertion"), reqs[1].form().at("client_assertion"));
}

TEST(ClientAuth, PrivateKeyJwtWithABadKeyFailsClearly) {
    OAuthConfig c;
    c.client_id = "client-123";
    c.client_auth = ClientAuthMethod::PrivateKeyJwt;
    c.client_private_key_pem = "not a key";
    c.token_endpoint = "http://127.0.0.1:1/token";
    EXPECT_THROW(refresh_access_token(HttpClient(), c, "rt"), JwtError);
}

//----------------------------------------------------------------------
// Other endpoints and grants
//----------------------------------------------------------------------

TEST(Endpoints, RevokeSendsTokenAndHint) {
    Server idp([](const Seen&) { return Reply{http::status::ok, ""}; });
    OAuthConfig c;
    c.client_id = "client-123";
    c.revocation_endpoint = idp.url("/revoke");
    revoke_token(HttpClient(), c, "rt-1", "refresh_token");
    const auto form = idp.requests().front().form();
    EXPECT_EQ(form.at("token"), "rt-1");
    EXPECT_EQ(form.at("token_type_hint"), "refresh_token");
    EXPECT_EQ(form.at("client_id"), "client-123");
}

TEST(Endpoints, RevokeErrorSurfacesAsOAuthError) {
    Server idp([](const Seen&) { return json_reply({{"error", "unsupported_token_type"}}, http::status::bad_request); });
    OAuthConfig c;
    c.client_id = "c";
    c.revocation_endpoint = idp.url("/revoke");
    try {
        revoke_token(HttpClient(), c, "t");
        FAIL() << "expected OAuthError";
    } catch (const OAuthError& e) {
        EXPECT_EQ(e.error(), "unsupported_token_type");
    }
}

TEST(Endpoints, MissingEndpointIsAnArgumentError) {
    OAuthConfig c;
    c.client_id = "c";
    EXPECT_THROW(revoke_token(HttpClient(), c, "t"), std::invalid_argument);
    EXPECT_THROW(introspect_token(HttpClient(), c, "t"), std::invalid_argument);
    EXPECT_THROW(fetch_userinfo(HttpClient(), c, "t"), std::invalid_argument);
    EXPECT_THROW(build_end_session_url(c), std::invalid_argument);
}

TEST(Endpoints, IntrospectReturnsTheAnswer) {
    Server idp([](const Seen&) { return json_reply({{"active", true}, {"scope", "openid"}}); });
    OAuthConfig c;
    c.client_id = "c";
    c.introspection_endpoint = idp.url("/introspect");
    const auto result = introspect_token(HttpClient(), c, "at-1", "access_token");
    EXPECT_TRUE(result.at("active").get<bool>());
    EXPECT_EQ(idp.requests().front().form().at("token"), "at-1");
}

TEST(Endpoints, UserinfoSendsABearerTokenAndChecksTheSubject) {
    Server idp([](const Seen&) { return json_reply({{"sub", "user-42"}, {"email", "ada@example.test"}}); });
    OAuthConfig c;
    c.userinfo_endpoint = idp.url("/userinfo");
    const auto info = fetch_userinfo(HttpClient(), c, "at-1", "user-42");
    EXPECT_EQ(info.at("email"), "ada@example.test");
    EXPECT_EQ(idp.requests().front().header("Authorization"), "Bearer at-1");
    EXPECT_THROW(fetch_userinfo(HttpClient(), c, "at-1", "someone-else"), std::runtime_error);
}

TEST(Endpoints, UserinfoUnauthorizedIsInvalidToken) {
    Server idp([](const Seen&) { return Reply{http::status::unauthorized, ""}; });
    OAuthConfig c;
    c.userinfo_endpoint = idp.url("/userinfo");
    try {
        fetch_userinfo(HttpClient(), c, "bad");
        FAIL() << "expected OAuthError";
    } catch (const OAuthError& e) {
        EXPECT_EQ(e.error(), "invalid_token");
    }
}

TEST(Grants, ClientCredentials) {
    Server idp([](const Seen&) { return json_reply({{"access_token", "svc-token"}, {"token_type", "Bearer"}, {"expires_in", 60}}); });
    OAuthConfig c;
    c.client_id = "svc";
    c.client_secret = "s3cret";
    c.token_endpoint = idp.url("/token");
    const TokenResponse t = request_client_credentials_token(HttpClient(), c, {"api.read", "api.write"});
    EXPECT_EQ(t.access_token, "svc-token");
    const auto form = idp.requests().front().form();
    EXPECT_EQ(form.at("grant_type"), "client_credentials");
    EXPECT_EQ(form.at("scope"), "api.read api.write");
    EXPECT_EQ(form.at("client_secret"), "s3cret");
}

TEST(EndSession, UrlCarriesHintAndRedirect) {
    OAuthConfig c;
    c.end_session_endpoint = "https://idp.example.test/connect/endsession";
    EXPECT_EQ(build_end_session_url(c), c.end_session_endpoint);
    const std::string url = build_end_session_url(c, "the.id.token", "https://app.example/signed-out", "st");
    EXPECT_NE(url.find("endsession?id_token_hint=the.id.token"), std::string::npos);
    EXPECT_NE(url.find("post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Fsigned-out"), std::string::npos);
    EXPECT_NE(url.find("&state=st"), std::string::npos);
}

//----------------------------------------------------------------------
// Device flow
//----------------------------------------------------------------------

namespace {

Reply device_start_reply() {
    return json_reply({{"device_code", "dev-1"}, {"user_code", "WDJB-MJHT"}, {"verification_uri", "https://idp.example.test/device"},
                       {"verification_uri_complete", "https://idp.example.test/device?c=WDJB-MJHT"}, {"expires_in", 600}, {"interval", 5}});
}

}  // namespace

TEST(DeviceFlow, WaitsThroughPendingAndSlowDownThenReturnsTheToken) {
    std::atomic<int> polls{0};
    Server idp([&](const Seen& r) {
        if (r.target == "/device") return device_start_reply();
        const int n = ++polls;
        if (n == 1) return json_reply({{"error", "authorization_pending"}}, http::status::bad_request);
        if (n == 2) return json_reply({{"error", "slow_down"}}, http::status::bad_request);
        return json_reply({{"access_token", "at-dev"}, {"token_type", "Bearer"}, {"expires_in", 3600}, {"refresh_token", "rt-dev"}});
    });

    DeviceFlowOptions options;
    options.config.client_id = "client-123";
    options.config.device_authorization_endpoint = idp.url("/device");
    options.config.token_endpoint = idp.url("/token");
    options.scopes = {"openid", "offline_access"};
    std::vector<long long> sleeps;
    options.sleep = [&](std::chrono::seconds s) { sleeps.push_back(s.count()); };
    DeviceAuthorization shown;
    options.show_instructions = [&](const DeviceAuthorization& a) { shown = a; };

    const TokenResponse token = run_device_login(options);
    EXPECT_EQ(token.access_token, "at-dev");
    EXPECT_EQ(shown.user_code, "WDJB-MJHT");
    EXPECT_EQ(shown.verification_uri_complete.value_or(""), "https://idp.example.test/device?c=WDJB-MJHT");
    EXPECT_EQ(sleeps, (std::vector<long long>{5, 5, 10}));  // slow_down adds 5 s from then on

    const auto start = idp.requests()[0].form();
    EXPECT_EQ(start.at("scope"), "openid offline_access");
    EXPECT_EQ(start.at("client_id"), "client-123");
    const auto poll = idp.requests()[1].form();
    EXPECT_EQ(poll.at("grant_type"), "urn:ietf:params:oauth:grant-type:device_code");
    EXPECT_EQ(poll.at("device_code"), "dev-1");
}

TEST(DeviceFlow, DenialSurfacesAsOAuthError) {
    Server idp([](const Seen& r) {
        if (r.target == "/device") return device_start_reply();
        return json_reply({{"error", "access_denied"}}, http::status::bad_request);
    });
    DeviceFlowOptions options;
    options.config.client_id = "c";
    options.config.device_authorization_endpoint = idp.url("/device");
    options.config.token_endpoint = idp.url("/token");
    options.sleep = [](std::chrono::seconds) {};
    options.show_instructions = [](const DeviceAuthorization&) {};
    try {
        run_device_login(options);
        FAIL() << "expected OAuthError";
    } catch (const OAuthError& e) {
        EXPECT_EQ(e.error(), "access_denied");
    }
}

TEST(DeviceFlow, GivesUpWhenTheCodeExpires) {
    Server idp([](const Seen& r) {
        if (r.target == "/device") {
            return json_reply({{"device_code", "d"}, {"user_code", "u"}, {"verification_uri", "https://x"}, {"expires_in", 12}, {"interval", 5}});
        }
        return json_reply({{"error", "authorization_pending"}}, http::status::bad_request);
    });
    DeviceFlowOptions options;
    options.config.client_id = "c";
    options.config.device_authorization_endpoint = idp.url("/device");
    options.config.token_endpoint = idp.url("/token");
    options.sleep = [](std::chrono::seconds) {};
    options.show_instructions = [](const DeviceAuthorization&) {};
    try {
        run_device_login(options);
        FAIL() << "expected OAuthError";
    } catch (const OAuthError& e) {
        EXPECT_EQ(e.error(), "expired_token");
    }
    EXPECT_EQ(idp.count(), 1u + 3u);  // start + polls at 5, 10 and 15 s (the last one crosses the 12 s expiry)
}

TEST(DeviceFlow, AcceptsGoogleStyleVerificationUrl) {
    Server idp([](const Seen&) {
        return json_reply({{"device_code", "d"}, {"user_code", "u"}, {"verification_url", "https://www.google.com/device"}, {"expires_in", 1800}, {"interval", 5}});
    });
    OAuthConfig c;
    c.client_id = "c";
    c.device_authorization_endpoint = idp.url("/device");
    EXPECT_EQ(start_device_authorization(HttpClient(), c).verification_uri, "https://www.google.com/device");
}

TEST(DeviceFlow, RequiresAnEndpoint) {
    OAuthConfig c;
    c.client_id = "c";
    EXPECT_THROW(start_device_authorization(HttpClient(), c), std::invalid_argument);
}

//----------------------------------------------------------------------
// Token response leniency
//----------------------------------------------------------------------

TEST(TokenResponse, ToleratesStringExpiresInAndMissingTokenType) {
    const auto t = parse_token_response(std::string_view(R"({"access_token":"a","expires_in":"3599"})"));
    EXPECT_EQ(t.expires_in, 3599);
    EXPECT_EQ(t.token_type, "Bearer");
    EXPECT_EQ(parse_token_response(std::string_view(R"({"access_token":"a","token_type":"bearer","expires_in":60.0})")).expires_in, 60);
    EXPECT_EQ(parse_token_response(std::string_view(R"({"access_token":"a","expires_in":"soon"})")).expires_in, 0);
}

TEST(OAuthErrorType, CarriesErrorUri) {
    Server idp([](const Seen&) {
        return json_reply({{"error", "invalid_scope"}, {"error_description", "no such scope"}, {"error_uri", "https://idp.example/errors/invalid_scope"}},
                          http::status::bad_request);
    });
    OAuthConfig c;
    c.client_id = "c";
    c.token_endpoint = idp.url("/token");
    try {
        refresh_access_token(HttpClient(), c, "rt");
        FAIL() << "expected OAuthError";
    } catch (const OAuthError& e) {
        EXPECT_EQ(e.error_uri(), "https://idp.example/errors/invalid_scope");
        EXPECT_EQ(e.description(), "no such scope");
    }
}
