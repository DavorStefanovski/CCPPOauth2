#include <thread>

#include "gtest/gtest.h"
#include "ccppoauth2.hpp"
#include "ccppoauth2/http_client.hpp"
#include "ccppoauth2/loopback_server.hpp"

using namespace ccppoauth2;

TEST(ParseUrl, HttpsDefaults) {
    const Url u = parse_url("https://accounts.google.com/o/oauth2/v2/auth?x=1");
    EXPECT_EQ(u.scheme, "https");
    EXPECT_EQ(u.host, "accounts.google.com");
    EXPECT_EQ(u.port, "443");
    EXPECT_EQ(u.target, "/o/oauth2/v2/auth?x=1");
}

TEST(ParseUrl, ExplicitPortAndNoPath) {
    const Url u = parse_url("http://127.0.0.1:8080");
    EXPECT_EQ(u.port, "8080");
    EXPECT_EQ(u.target, "/");
}

TEST(ParseUrl, QueryWithoutPathAndFragment) {
    const Url u = parse_url("http://localhost?a=b#frag");
    EXPECT_EQ(u.host, "localhost");
    EXPECT_EQ(u.port, "80");
    EXPECT_EQ(u.target, "/?a=b");
}

TEST(ParseUrl, Ipv6Literal) {
    const Url u = parse_url("http://[::1]:9000/cb");
    EXPECT_EQ(u.host, "::1");
    EXPECT_EQ(u.port, "9000");
}

TEST(ParseUrl, RejectsBadInput) {
    EXPECT_THROW(parse_url("ftp://example.com"), std::invalid_argument);
    EXPECT_THROW(parse_url("example.com/path"), std::invalid_argument);
    EXPECT_THROW(parse_url("http:///path"), std::invalid_argument);
    EXPECT_THROW(parse_url("http://user:pw@example.com/"), std::invalid_argument);
}

TEST(LoopbackServer, RejectsNonLoopbackBind) {
    EXPECT_THROW(LoopbackServer("0.0.0.0"), std::invalid_argument);
}

TEST(LoopbackServer, CapturesCallbackAndIgnoresOtherPaths) {
    LoopbackServer server("127.0.0.1", 0, "/callback");
    ASSERT_NE(server.port(), 0);
    EXPECT_EQ(server.redirect_uri(), "http://127.0.0.1:" + std::to_string(server.port()) + "/callback");

    HttpResponse favicon_res, callback_res;
    std::thread browser([&] {
        HttpClient client;
        favicon_res = client.get("http://127.0.0.1:" + std::to_string(server.port()) + "/favicon.ico");
        callback_res = client.get(server.redirect_uri() + "?code=a%20b&state=xyz");
    });

    const auto params = server.wait_for_callback(std::chrono::seconds(10), "<p>hello</p>");
    browser.join();

    EXPECT_EQ(favicon_res.status, 404);
    EXPECT_EQ(callback_res.status, 200);
    EXPECT_EQ(callback_res.body, "<p>hello</p>");
    EXPECT_EQ(params.at("code"), "a b");
    EXPECT_EQ(params.at("state"), "xyz");
}

TEST(LoopbackServer, TimesOut) {
    LoopbackServer server;
    EXPECT_THROW(server.wait_for_callback(std::chrono::seconds(1), "x"), std::runtime_error);
}

// ---- HTTPS loopback ---------------------------------------------------------------

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <filesystem>
#include <fstream>

namespace {

// Writes a throwaway self-signed cert (SAN: localhost, 127.0.0.1) and key as PEM.
void make_self_signed(const std::filesystem::path& cert_path, const std::filesystem::path& key_path) {
    EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(2048));
    ASSERT_NE(pkey, nullptr);
    X509* x = X509_new();
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), 60 * 60);
    X509_set_pubkey(x, pkey);
    X509_NAME* name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
    X509_set_issuer_name(x, name);
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, x, x, nullptr, nullptr, 0);
    X509_EXTENSION* san = X509V3_EXT_conf_nid(nullptr, &ctx, NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1");
    X509_add_ext(x, san, -1);
    X509_EXTENSION_free(san);
    ASSERT_GT(X509_sign(x, pkey, EVP_sha256()), 0);

    // BIO instead of FILE*: handing a FILE* to the OpenSSL DLL crashes on Windows (OPENSSL_Applink).
    BIO* cert_bio = BIO_new_file(cert_path.string().c_str(), "wb");
    PEM_write_bio_X509(cert_bio, x);
    BIO_free(cert_bio);
    BIO* key_bio = BIO_new_file(key_path.string().c_str(), "wb");
    PEM_write_bio_PrivateKey(key_bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    BIO_free(key_bio);
    X509_free(x);
    EVP_PKEY_free(pkey);
}

}  // namespace

TEST(LoopbackServer, ServesHttpsOnLocalhostRedirectUri) {
    const auto dir = std::filesystem::temp_directory_path() / "ccppoauth2_tls_test";
    std::filesystem::create_directories(dir);
    make_self_signed(dir / "cert.pem", dir / "key.pem");

    LoopbackServerOptions o;
    o.path = "/signin-oidc";
    o.redirect_host = "localhost";
    o.tls_cert_file = (dir / "cert.pem").string();
    o.tls_key_file = (dir / "key.pem").string();
    LoopbackServer server(o);
    EXPECT_EQ(server.redirect_uri(), "https://localhost:" + std::to_string(server.port()) + "/signin-oidc");

    HttpResponse res;
    std::thread browser([&] {
        HttpClientOptions co;
        co.ca_file = (dir / "cert.pem").string();  // trust our throwaway cert
        res = HttpClient(co).get(server.redirect_uri() + "?code=c&state=s");
    });
    const auto params = server.wait_for_callback(std::chrono::seconds(10), "<p>secure</p>");
    browser.join();

    EXPECT_EQ(res.status, 200);
    EXPECT_EQ(res.body, "<p>secure</p>");
    EXPECT_EQ(params.at("code"), "c");
    std::filesystem::remove_all(dir);
}

TEST(LoopbackServer, RejectsHalfConfiguredTls) {
    LoopbackServerOptions o;
    o.tls_cert_file = "only-cert.pem";
    EXPECT_THROW(LoopbackServer{o}, std::invalid_argument);
}
