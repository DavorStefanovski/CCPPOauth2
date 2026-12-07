#include "ccppoauth2/jwt.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include <algorithm>
#include <memory>

namespace ccppoauth2 {

namespace {

template <class T, void (*Free)(T*)>
struct Deleter {
    void operator()(T* p) const { if (p) Free(p); }
};
using PKey = std::unique_ptr<EVP_PKEY, Deleter<EVP_PKEY, EVP_PKEY_free>>;
using PKeyCtx = std::unique_ptr<EVP_PKEY_CTX, Deleter<EVP_PKEY_CTX, EVP_PKEY_CTX_free>>;
using MdCtx = std::unique_ptr<EVP_MD_CTX, Deleter<EVP_MD_CTX, EVP_MD_CTX_free>>;
using Bn = std::unique_ptr<BIGNUM, Deleter<BIGNUM, BN_free>>;
using ParamBld = std::unique_ptr<OSSL_PARAM_BLD, Deleter<OSSL_PARAM_BLD, OSSL_PARAM_BLD_free>>;
using Params = std::unique_ptr<OSSL_PARAM, Deleter<OSSL_PARAM, OSSL_PARAM_free>>;
using Sig = std::unique_ptr<ECDSA_SIG, Deleter<ECDSA_SIG, ECDSA_SIG_free>>;
struct BioFree { void operator()(BIO* b) const { if (b) BIO_free_all(b); } };
using Bio = std::unique_ptr<BIO, BioFree>;

enum class Family { Rsa, RsaPss, Ec };

struct Alg {
    const char* name;
    const EVP_MD* (*md)();
    Family family;
    const char* curve;  // JWK "crv" for EC
    const char* ossl_curve;
    std::size_t coord;  // EC coordinate size in bytes
};

const Alg kAlgs[] = {
    {"RS256", EVP_sha256, Family::Rsa, "", "", 0},
    {"RS384", EVP_sha384, Family::Rsa, "", "", 0},
    {"RS512", EVP_sha512, Family::Rsa, "", "", 0},
    {"PS256", EVP_sha256, Family::RsaPss, "", "", 0},
    {"PS384", EVP_sha384, Family::RsaPss, "", "", 0},
    {"PS512", EVP_sha512, Family::RsaPss, "", "", 0},
    {"ES256", EVP_sha256, Family::Ec, "P-256", "prime256v1", 32},
    {"ES384", EVP_sha384, Family::Ec, "P-384", "secp384r1", 48},
    {"ES512", EVP_sha512, Family::Ec, "P-521", "secp521r1", 66},
};

const Alg* find_alg(const std::string& name) {
    for (const auto& a : kAlgs) if (name == a.name) return &a;
    return nullptr;
}

const unsigned char* uc(const std::string& s) { return reinterpret_cast<const unsigned char*>(s.data()); }

std::string b64u_decode(const std::string& s, const char* what) {
    const auto out = detail::base64_url_decode(s);
    if (!out) throw JwtError(std::string("Invalid base64url in ") + what);
    return *out;
}

std::string jstr(const nlohmann::json& j, const char* key) {
    const auto it = j.find(key);
    return it != j.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

//----------------------------------------------------------------------
// Keys
//----------------------------------------------------------------------

PKey public_key_from_jwk(const Jwk& jwk) {
    ParamBld bld(OSSL_PARAM_BLD_new());
    if (!bld) throw JwtError("Out of memory");
    Bn bn_n, bn_e;
    std::string point;
    const char* type = nullptr;

    if (jwk.kty == "RSA") {
        type = "RSA";
        const std::string n = b64u_decode(jwk.n, "JWK n"), e = b64u_decode(jwk.e, "JWK e");
        bn_n.reset(BN_bin2bn(uc(n), static_cast<int>(n.size()), nullptr));
        bn_e.reset(BN_bin2bn(uc(e), static_cast<int>(e.size()), nullptr));
        if (!bn_n || !bn_e || BN_num_bits(bn_n.get()) < 2048) throw JwtError("RSA key is missing or shorter than 2048 bits");
        if (!OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, bn_n.get()) ||
            !OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, bn_e.get())) {
            throw JwtError("Cannot build RSA key");
        }
    } else if (jwk.kty == "EC") {
        type = "EC";
        const Alg* curve = nullptr;
        for (const auto& a : kAlgs) if (a.family == Family::Ec && jwk.crv == a.curve) curve = &a;
        if (!curve) throw JwtError("Unsupported EC curve: " + jwk.crv);
        std::string x = b64u_decode(jwk.x, "JWK x"), y = b64u_decode(jwk.y, "JWK y");
        if (x.size() > curve->coord || y.size() > curve->coord) throw JwtError("EC coordinate too long");
        x.insert(0, curve->coord - x.size(), '\0');
        y.insert(0, curve->coord - y.size(), '\0');
        point = std::string(1, '\x04') + x + y;
        if (!OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, curve->ossl_curve, 0) ||
            !OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size())) {
            throw JwtError("Cannot build EC key");
        }
    } else {
        throw JwtError("Unsupported key type: " + jwk.kty);
    }

    Params params(OSSL_PARAM_BLD_to_param(bld.get()));
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, type, nullptr));
    EVP_PKEY* raw = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) <= 0 ||
        EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params.get()) <= 0) {
        throw JwtError("The JWK is not a valid public key");
    }
    return PKey(raw);
}

void set_pss(EVP_PKEY_CTX* pctx, const EVP_MD* md) {
    if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md) <= 0) {
        throw JwtError("Cannot configure RSA-PSS");
    }
}

bool verify_signature(EVP_PKEY* key, const Alg& alg, const std::string& input, const std::string& signature) {
    std::string der;
    const std::string* sig = &signature;
    if (alg.family == Family::Ec) {  // JWS uses raw r||s, OpenSSL wants DER
        if (signature.size() != 2 * alg.coord) return false;
        Sig es(ECDSA_SIG_new());
        BIGNUM* r = BN_bin2bn(uc(signature), static_cast<int>(alg.coord), nullptr);
        BIGNUM* s = BN_bin2bn(uc(signature) + alg.coord, static_cast<int>(alg.coord), nullptr);
        if (!es || !r || !s || !ECDSA_SIG_set0(es.get(), r, s)) { BN_free(r); BN_free(s); return false; }
        const int len = i2d_ECDSA_SIG(es.get(), nullptr);
        if (len <= 0) return false;
        der.resize(static_cast<std::size_t>(len));
        unsigned char* p = reinterpret_cast<unsigned char*>(der.data());
        if (i2d_ECDSA_SIG(es.get(), &p) != len) return false;
        sig = &der;
    }

    MdCtx md_ctx(EVP_MD_CTX_new());
    EVP_PKEY_CTX* pctx = nullptr;
    if (!md_ctx || EVP_DigestVerifyInit(md_ctx.get(), &pctx, alg.md(), nullptr, key) <= 0) return false;
    if (alg.family == Family::RsaPss) set_pss(pctx, alg.md());
    return EVP_DigestVerify(md_ctx.get(), uc(*sig), sig->size(), uc(input), input.size()) == 1;
}

std::string b64u(const std::string& s) { return detail::base64_url_encode(s); }

}  // namespace

//----------------------------------------------------------------------
// Jwks
//----------------------------------------------------------------------

Jwks Jwks::parse(const nlohmann::json& document) {
    Jwks out;
    const auto it = document.is_object() ? document.find("keys") : document.end();
    if (it == document.end() || !it->is_array()) throw JwtError("JWKS document has no \"keys\" array");
    for (const auto& k : *it) {
        if (!k.is_object()) continue;
        Jwk jwk;
        jwk.kty = jstr(k, "kty");
        if (jwk.kty != "RSA" && jwk.kty != "EC") continue;
        jwk.kid = jstr(k, "kid");
        jwk.alg = jstr(k, "alg");
        jwk.use = jstr(k, "use");
        jwk.crv = jstr(k, "crv");
        jwk.n = jstr(k, "n");
        jwk.e = jstr(k, "e");
        jwk.x = jstr(k, "x");
        jwk.y = jstr(k, "y");
        out.keys_.push_back(std::move(jwk));
    }
    return out;
}

const Jwk* Jwks::find(const std::string& kid) const {
    const Jwk* only = nullptr;
    int signing = 0;
    for (const auto& k : keys_) {
        if (k.use == "enc") continue;
        if (!kid.empty() && k.kid == kid) return &k;
        only = &k;
        ++signing;
    }
    return kid.empty() && signing == 1 ? only : nullptr;
}

std::vector<std::string> default_jwt_algorithms() {
    return {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"};
}

//----------------------------------------------------------------------
// Verify / sign
//----------------------------------------------------------------------

nlohmann::json verify_jwt_signature(const std::string& jwt, const Jwks& keys,
                                    const std::vector<std::string>& allowed_algs) {
    const auto dot1 = jwt.find('.');
    const auto dot2 = dot1 == std::string::npos ? dot1 : jwt.find('.', dot1 + 1);
    if (dot2 == std::string::npos || jwt.find('.', dot2 + 1) != std::string::npos) throw JwtError("Not a compact JWS");

    nlohmann::json header, payload;
    try {
        header = nlohmann::json::parse(b64u_decode(jwt.substr(0, dot1), "JWT header"));
        payload = nlohmann::json::parse(b64u_decode(jwt.substr(dot1 + 1, dot2 - dot1 - 1), "JWT payload"));
    } catch (const nlohmann::json::exception&) {
        throw JwtError("JWT header or payload is not valid JSON");
    }
    if (!header.is_object() || !payload.is_object()) throw JwtError("JWT header or payload is not a JSON object");
    if (header.contains("crit")) throw JwtError("JWT uses critical header extensions this library does not understand");

    const std::string alg_name = jstr(header, "alg");
    const Alg* alg = find_alg(alg_name);
    if (!alg || std::find(allowed_algs.begin(), allowed_algs.end(), alg_name) == allowed_algs.end()) {
        throw JwtError("JWT algorithm not accepted: " + (alg_name.empty() ? std::string("(none)") : alg_name));
    }

    const Jwk* jwk = keys.find(jstr(header, "kid"));
    if (!jwk) throw JwtUnknownKeyError("No signing key for kid \"" + jstr(header, "kid") + "\"");

    // The key decides which algorithm family may be used, never the token (algorithm confusion).
    const bool kty_ok = alg->family == Family::Ec ? (jwk->kty == "EC" && jwk->crv == alg->curve) : jwk->kty == "RSA";
    if (!kty_ok || (!jwk->alg.empty() && jwk->alg != alg_name)) throw JwtError("Key does not match the JWT algorithm");

    const PKey key = public_key_from_jwk(*jwk);
    const std::string signature = b64u_decode(jwt.substr(dot2 + 1), "JWT signature");
    if (!verify_signature(key.get(), *alg, jwt.substr(0, dot2), signature)) throw JwtError("JWT signature is invalid");
    return payload;
}

std::string sign_jwt(const nlohmann::json& header, const nlohmann::json& claims, const std::string& alg_name,
                     const std::string& private_key_pem) {
    const Alg* alg = find_alg(alg_name);
    if (!alg) throw JwtError("Unsupported signing algorithm: " + alg_name);

    Bio bio(BIO_new_mem_buf(private_key_pem.data(), static_cast<int>(private_key_pem.size())));
    PKey key(bio ? PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr) : nullptr);
    if (!key) throw JwtError("Cannot read the private key (expected an unencrypted PEM key)");
    const bool is_ec = EVP_PKEY_is_a(key.get(), "EC") == 1;
    if ((alg->family == Family::Ec) != is_ec) throw JwtError("Private key does not fit algorithm " + alg_name);

    nlohmann::json h = header;
    h["alg"] = alg_name;
    const std::string input = b64u(h.dump()) + "." + b64u(claims.dump());

    MdCtx md_ctx(EVP_MD_CTX_new());
    EVP_PKEY_CTX* pctx = nullptr;
    if (!md_ctx || EVP_DigestSignInit(md_ctx.get(), &pctx, alg->md(), nullptr, key.get()) <= 0) {
        throw JwtError("Cannot initialise signing");
    }
    if (alg->family == Family::RsaPss) set_pss(pctx, alg->md());
    std::size_t len = 0;
    if (EVP_DigestSign(md_ctx.get(), nullptr, &len, uc(input), input.size()) <= 0) throw JwtError("Signing failed");
    std::string sig(len, '\0');
    if (EVP_DigestSign(md_ctx.get(), reinterpret_cast<unsigned char*>(sig.data()), &len, uc(input), input.size()) <= 0) {
        throw JwtError("Signing failed");
    }
    sig.resize(len);

    if (alg->family == Family::Ec) {  // DER -> raw r||s
        const unsigned char* p = uc(sig);
        Sig es(d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(sig.size())));
        const BIGNUM *r = nullptr, *s = nullptr;
        if (!es) throw JwtError("Signing failed");
        ECDSA_SIG_get0(es.get(), &r, &s);
        std::string raw(2 * alg->coord, '\0');
        if (BN_bn2binpad(r, reinterpret_cast<unsigned char*>(raw.data()), static_cast<int>(alg->coord)) < 0 ||
            BN_bn2binpad(s, reinterpret_cast<unsigned char*>(raw.data()) + alg->coord, static_cast<int>(alg->coord)) < 0) {
            throw JwtError("Signing failed");
        }
        sig = std::move(raw);
    }
    return input + "." + b64u(sig);
}

//----------------------------------------------------------------------
// ID token claims
//----------------------------------------------------------------------

void check_id_token_claims(const nlohmann::json& claims, const IdTokenRules& rules) {
    using Clock = std::chrono::system_clock;
    const double now = static_cast<double>(
        std::chrono::duration_cast<std::chrono::seconds>(rules.now.value_or(Clock::now()).time_since_epoch()).count());
    const double leeway = static_cast<double>(rules.leeway.count());

    if (jstr(claims, "iss") != rules.issuer) {
        throw JwtError("ID token issuer mismatch (expected " + rules.issuer + ", got \"" + jstr(claims, "iss") + "\")");
    }

    const auto aud = claims.find("aud");
    bool aud_ok = false;
    std::size_t aud_count = 0;
    if (aud != claims.end()) {
        if (aud->is_string()) {
            aud_count = 1;
            aud_ok = aud->get<std::string>() == rules.audience;
        } else if (aud->is_array()) {
            aud_count = aud->size();
            for (const auto& a : *aud) aud_ok = aud_ok || (a.is_string() && a.get<std::string>() == rules.audience);
        }
    }
    if (!aud_ok) throw JwtError("ID token was not issued for this client (aud)");
    if (aud_count > 1 && jstr(claims, "azp") != rules.audience) {
        throw JwtError("ID token has several audiences and azp is not this client");
    }

    const auto exp = claims.find("exp");
    if (exp == claims.end() || !exp->is_number()) throw JwtError("ID token has no exp");
    if (now > exp->get<double>() + leeway) throw JwtError("ID token has expired");
    if (const auto iat = claims.find("iat"); iat != claims.end() && iat->is_number() && iat->get<double>() > now + leeway) {
        throw JwtError("ID token was issued in the future");
    }
    if (const auto nbf = claims.find("nbf"); nbf != claims.end() && nbf->is_number() && nbf->get<double>() > now + leeway) {
        throw JwtError("ID token is not valid yet");
    }

    if (!rules.nonce.empty() && jstr(claims, "nonce") != rules.nonce) {
        throw JwtError("ID token nonce does not match the authorization request");
    }
}

//----------------------------------------------------------------------
// IdTokenVerifier
//----------------------------------------------------------------------

IdTokenVerifier::IdTokenVerifier(OAuthConfig config, HttpClientOptions http, std::chrono::seconds refetch_cooldown)
    : config_(std::move(config)), http_(std::move(http)), cooldown_(refetch_cooldown) {
    if (config_.issuer.empty() || config_.jwks_uri.empty()) {
        throw std::invalid_argument("ID token validation needs OAuthConfig::issuer and OAuthConfig::jwks_uri");
    }
}

void IdTokenVerifier::refresh_keys() {
    const HttpResponse res = http_.get(config_.jwks_uri);
    if (!res.ok()) throw std::runtime_error("Downloading the JWKS failed: HTTP " + std::to_string(res.status));
    try {
        keys_ = Jwks::parse(nlohmann::json::parse(res.body));
    } catch (const nlohmann::json::exception&) {
        throw JwtError("The JWKS response is not valid JSON");
    }
    fetched_at_ = std::chrono::steady_clock::now();
    fetched_ = true;
}

nlohmann::json IdTokenVerifier::verify(const std::string& id_token, const std::string& expected_nonce) {
    nlohmann::json claims;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!fetched_) refresh_keys();
        try {
            claims = verify_jwt_signature(id_token, keys_);
        } catch (const JwtUnknownKeyError&) {
            if (std::chrono::steady_clock::now() - fetched_at_ < cooldown_) throw;
            refresh_keys();  // the provider may have rotated its keys
            claims = verify_jwt_signature(id_token, keys_);
        }
    }
    IdTokenRules rules;
    rules.issuer = config_.issuer;
    rules.audience = config_.client_id;
    rules.nonce = expected_nonce;
    check_id_token_claims(claims, rules);
    return claims;
}

}  // namespace ccppoauth2
