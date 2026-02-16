#include "httplib.h"
#include "json.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/bn.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <memory>
#include <random>
#include <sstream>
#include <string>
#include <vector>

using json = nlohmann::json;

static std::int64_t now_unix() {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

static std::string random_hex(std::size_t bytes) {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(0, 255);

    std::ostringstream oss;
    for (std::size_t i = 0; i < bytes; i++) {
        int v = dist(gen);
        oss << std::hex << std::setw(2) << std::setfill('0') << (v & 0xff);
    }
    return oss.str();
}

// --- Base64url (no padding) ---
static std::string b64url_encode(const unsigned char* data, std::size_t len) {
    // Standard base64 via OpenSSL
    std::string b64;
    b64.resize(((len + 2) / 3) * 4);

    int outlen = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(&b64[0]), data, static_cast<int>(len));
    b64.resize(outlen);

    // Convert to base64url and strip padding '='
    for (char& c : b64) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    while (!b64.empty() && b64.back() == '=') b64.pop_back();
    return b64;
}

static std::string b64url_encode_str(const std::string& s) {
    return b64url_encode(reinterpret_cast<const unsigned char*>(s.data()), s.size());
}

static std::string bn_to_b64url(const BIGNUM* bn) {
    int nbytes = BN_num_bytes(bn);
    std::vector<unsigned char> buf(static_cast<std::size_t>(nbytes));
    BN_bn2bin(bn, buf.data());
    return b64url_encode(buf.data(), buf.size());
}

struct KeyPair {
    std::string kid;
    std::int64_t expires_at; // unix seconds
    EVP_PKEY* pkey;          // owns RSA private+public

    KeyPair(std::string kid_, std::int64_t exp_, EVP_PKEY* p) : kid(std::move(kid_)), expires_at(exp_), pkey(p) {}
    ~KeyPair() {
        if (pkey) EVP_PKEY_free(pkey);
    }
    KeyPair(const KeyPair&) = delete;
    KeyPair& operator=(const KeyPair&) = delete;
};

static EVP_PKEY* generate_rsa_2048() {
    EVP_PKEY* pkey = EVP_PKEY_new();
    if (!pkey) return nullptr;

    RSA* rsa = RSA_new();
    BIGNUM* e = BN_new();
    if (!rsa || !e) {
        if (e) BN_free(e);
        if (rsa) RSA_free(rsa);
        EVP_PKEY_free(pkey);
        return nullptr;
    }

    BN_set_word(e, RSA_F4);
    if (RSA_generate_key_ex(rsa, 2048, e, nullptr) != 1) {
        BN_free(e);
        RSA_free(rsa);
        EVP_PKEY_free(pkey);
        return nullptr;
    }
    BN_free(e);

    if (EVP_PKEY_assign_RSA(pkey, rsa) != 1) {
        RSA_free(rsa);
        EVP_PKEY_free(pkey);
        return nullptr;
    }
    // pkey owns rsa now
    return pkey;
}

static json public_jwk_from_key(EVP_PKEY* pkey, const std::string& kid) {
    RSA* rsa = EVP_PKEY_get1_RSA(pkey);
    if (!rsa) return json::object();

    const BIGNUM *n = nullptr, *e = nullptr;
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
    RSA_get0_key(rsa, &n, &e, nullptr);
#else
    n = rsa->n; e = rsa->e;
#endif

    json jwk;
    jwk["kty"] = "RSA";
    jwk["use"] = "sig";
    jwk["alg"] = "RS256";
    jwk["kid"] = kid;
    jwk["n"] = bn_to_b64url(n);
    jwk["e"] = bn_to_b64url(e);

    RSA_free(rsa);
    return jwk;
}

static std::string sign_rs256(EVP_PKEY* pkey, const std::string& message) {
    // RSASSA-PKCS1-v1_5 with SHA-256
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return "";

    std::string sig;
    size_t siglen = 0;

    if (EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, pkey) != 1) {
        EVP_MD_CTX_free(ctx);
        return "";
    }

    if (EVP_DigestSignUpdate(ctx, message.data(), message.size()) != 1) {
        EVP_MD_CTX_free(ctx);
        return "";
    }

    if (EVP_DigestSignFinal(ctx, nullptr, &siglen) != 1) {
        EVP_MD_CTX_free(ctx);
        return "";
    }

    sig.resize(siglen);
    if (EVP_DigestSignFinal(ctx, reinterpret_cast<unsigned char*>(&sig[0]), &siglen) != 1) {
        EVP_MD_CTX_free(ctx);
        return "";
    }
    sig.resize(siglen);
    EVP_MD_CTX_free(ctx);

    return b64url_encode(reinterpret_cast<const unsigned char*>(sig.data()), sig.size());
}

static std::string make_jwt_rs256(const KeyPair& key, std::int64_t iat, std::int64_t exp) {
    json header = {{"alg","RS256"}, {"typ","JWT"}, {"kid", key.kid}};
    json payload = {{"sub","user123"}, {"iss","jwks-server"}, {"iat", iat}, {"exp", exp}};

    std::string header_b64 = b64url_encode_str(header.dump());
    std::string payload_b64 = b64url_encode_str(payload.dump());
    std::string signing_input = header_b64 + "." + payload_b64;

    std::string sig_b64 = sign_rs256(key.pkey, signing_input);
    return signing_input + "." + sig_b64;
}

struct KeyStore {
    std::unique_ptr<KeyPair> active;
    std::unique_ptr<KeyPair> expired;

    KeyStore() {
        // Active key expires in the future
        EVP_PKEY* a = generate_rsa_2048();
        // Expired key already expired
        EVP_PKEY* x = generate_rsa_2048();

        const std::int64_t now = now_unix();
        active = std::make_unique<KeyPair>(random_hex(8), now + 3600, a);   // +1 hour
        expired = std::make_unique<KeyPair>(random_hex(8), now - 3600, x);  // -1 hour
    }

    bool is_expired(const KeyPair& k) const {
        return now_unix() >= k.expires_at;
    }

    json jwks() const {
        json out;
        out["keys"] = json::array();
        if (active && !is_expired(*active)) {
            out["keys"].push_back(public_jwk_from_key(active->pkey, active->kid));
        }
        // DO NOT serve expired key
        return out;
    }
};

static void respond_method_not_allowed(httplib::Response& res) {
    res.status = 405;
    res.set_content("Method Not Allowed", "text/plain");
}

int main() {
    KeyStore keys;

    httplib::Server svr;

    // JWKS endpoint (GET only)
    svr.Get("/.well-known/jwks.json", [&](const httplib::Request&, httplib::Response& res) {
        json jwks = keys.jwks();
        res.status = 200;
        res.set_content(jwks.dump(), "application/json");
    });
    svr.Post("/.well-known/jwks.json", [&](const httplib::Request&, httplib::Response& res) {
        respond_method_not_allowed(res);
    });

    // /auth endpoint (POST only)
    svr.Post("/auth", [&](const httplib::Request& req, httplib::Response& res) {
        const bool want_expired = req.has_param("expired"); // query param presence
        const std::int64_t now = now_unix();

        const KeyPair& k = want_expired ? *keys.expired : *keys.active;

        // If expired=true, return token signed with expired key AND exp in the past.
        std::int64_t iat = now;
        std::int64_t exp = want_expired ? (now - 60) : (now + 300); // past vs +5 minutes

        std::string token = make_jwt_rs256(k, iat, exp);

        json body = {{"token", token}};
        res.status = 200;
        res.set_content(body.dump(), "application/json");
    });
    svr.Get("/auth", [&](const httplib::Request&, httplib::Response& res) {
        respond_method_not_allowed(res);
    });

    std::cout << "Listening on http://localhost:8080\n";
    std::cout << "JWKS:  http://localhost:8080/.well-known/jwks.json\n";
    std::cout << "AUTH:  POST http://localhost:8080/auth\n";
    std::cout << "AUTH(expired): POST http://localhost:8080/auth?expired=true\n";

    svr.listen("0.0.0.0", 8080);
    return 0;
}
