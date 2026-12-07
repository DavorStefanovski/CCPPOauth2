// Throwaway signing keys for JWT tests: a PEM private key plus the matching JWK.
#pragma once

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "ccppoauth2.hpp"

namespace testkeys {

struct Key {
    std::string pem;       ///< PKCS#8 private key
    nlohmann::json jwk;    ///< public JWK, with kid / use / alg
    std::string alg;
};

inline std::string b64u_bn(const BIGNUM* bn, int pad_to = 0) {
    std::vector<unsigned char> buf(static_cast<std::size_t>(std::max(BN_num_bytes(bn), pad_to)));
    if (pad_to > 0) {
        BN_bn2binpad(bn, buf.data(), pad_to);
    } else {
        buf.resize(static_cast<std::size_t>(BN_bn2bin(bn, buf.data())));
    }
    return ccppoauth2::detail::base64_url_encode(std::string(buf.begin(), buf.end()));
}

inline std::string private_pem(EVP_PKEY* pkey) {
    std::unique_ptr<BIO, decltype(&BIO_free_all)> bio(BIO_new(BIO_s_mem()), BIO_free_all);
    if (PEM_write_bio_PrivateKey(bio.get(), pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1) throw std::runtime_error("pem");
    char* data = nullptr;
    const long len = BIO_get_mem_data(bio.get(), &data);
    return std::string(data, static_cast<std::size_t>(len));
}

inline Key make_rsa(const std::string& kid, const std::string& alg = "RS256") {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(EVP_RSA_gen(2048), EVP_PKEY_free);
    if (!pkey) throw std::runtime_error("RSA keygen failed");
    BIGNUM *n = nullptr, *e = nullptr;
    EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_RSA_N, &n);
    EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_RSA_E, &e);
    Key k;
    k.alg = alg;
    k.pem = private_pem(pkey.get());
    k.jwk = {{"kty", "RSA"}, {"kid", kid}, {"use", "sig"}, {"alg", alg}, {"n", b64u_bn(n)}, {"e", b64u_bn(e)}};
    BN_free(n);
    BN_free(e);
    return k;
}

inline Key make_ec(const std::string& kid) {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(EVP_EC_gen("P-256"), EVP_PKEY_free);
    if (!pkey) throw std::runtime_error("EC keygen failed");
    BIGNUM *x = nullptr, *y = nullptr;
    EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_EC_PUB_X, &x);
    EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_EC_PUB_Y, &y);
    Key k;
    k.alg = "ES256";
    k.pem = private_pem(pkey.get());
    k.jwk = {{"kty", "EC"}, {"kid", kid}, {"use", "sig"}, {"alg", "ES256"}, {"crv", "P-256"},
             {"x", b64u_bn(x, 32)}, {"y", b64u_bn(y, 32)}};
    BN_free(x);
    BN_free(y);
    return k;
}

inline nlohmann::json jwks_of(const std::vector<Key>& keys) {
    nlohmann::json doc = {{"keys", nlohmann::json::array()}};
    for (const auto& k : keys) doc["keys"].push_back(k.jwk);
    return doc;
}

}  // namespace testkeys
