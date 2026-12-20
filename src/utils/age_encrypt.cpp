// age_encrypt.cpp — age X25519 armor-format encryption (age-encryption.org/v1)
// Uses OpenSSL for X25519, HKDF-SHA-256, ChaCha20-Poly1305.

#include "age_encrypt.h"
#include <cstring>
#include <cstdint>
#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

static const std::string BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

// ---------- bech32 decode (for public key) ----------
static uint32_t bech32_polymod(const std::vector<uint8_t> &values)
{
    uint32_t chk = 1;
    const uint32_t gen[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    for (auto v : values)
    {
        uint32_t top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ uint32_t(v);
        for (int i = 0; i < 5; i++)
            if ((top >> i) & 1) chk ^= gen[i];
    }
    return chk;
}
static std::vector<uint8_t> bech32_hrp_expand(const std::string &hrp)
{
    std::vector<uint8_t> ret;
    for (char c : hrp) ret.push_back(uint8_t(c) >> 5);
    ret.push_back(0);
    for (char c : hrp) ret.push_back(uint8_t(c) & 31);
    return ret;
}
static bool bech32_verify_checksum(const std::string &hrp, const std::vector<uint8_t> &data)
{
    auto expanded = bech32_hrp_expand(hrp);
    expanded.insert(expanded.end(), data.begin(), data.end());
    return bech32_polymod(expanded) == 1;
}
static bool bech32_decode(const std::string &s, std::string &hrp, std::vector<uint8_t> &data)
{
    bool has_lower = false, has_upper = false;
    for (char c : s) { if (c >= 'a' && c <= 'z') has_lower = true; if (c >= 'A' && c <= 'Z') has_upper = true; }
    if (has_lower && has_upper) return false;
    std::string sl = s;
    for (auto &c : sl) if (c >= 'A' && c <= 'Z') c = c - 'A' + 'a';
    size_t pos = sl.rfind('1');
    if (pos == std::string::npos || pos < 1 || pos + 7 > sl.size()) return false;
    hrp = sl.substr(0, pos);
    std::vector<uint8_t> values;
    for (size_t i = pos + 1; i < sl.size(); i++)
    {
        size_t idx = BECH32_CHARSET.find(sl[i]);
        if (idx == std::string::npos) return false;
        values.push_back(static_cast<uint8_t>(idx));
    }
    if (!bech32_verify_checksum(hrp, values)) return false;
    values.resize(values.size() - 6);
    data.clear();
    uint32_t acc = 0; int bits = 0;
    for (auto v : values)
    {
        acc = (acc << 5) | v;
        bits += 5;
        while (bits >= 8) { bits -= 8; data.push_back(static_cast<uint8_t>((acc >> bits) & 0xff)); }
    }
    return true;
}

// ---------- base64 ----------
static std::string base64_encode(const uint8_t *data, size_t len)
{
    int out_len = static_cast<int>((len + 2) / 3 * 4);
    std::vector<char> buf(out_len + 1);
    int actual = EVP_EncodeBlock(reinterpret_cast<unsigned char *>(buf.data()), data, static_cast<int>(len));
    if (actual < 0) return "";
    buf[actual] = '\0';
    return std::string(buf.data(), actual);
}
static std::string base64_raw_encode(const uint8_t *data, size_t len)
{
    std::string s = base64_encode(data, len);
    // strip padding
    while (!s.empty() && s.back() == '=') s.pop_back();
    return s;
}

// ---------- HKDF-SHA-256 ----------
static bool hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len, const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    if (!kdf) return false;
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!ctx) return false;
    OSSL_PARAM params[5], *p = params;
    *p++ = OSSL_PARAM_construct_utf8_string("digest", const_cast<char *>("SHA256"), 0);
    *p++ = OSSL_PARAM_construct_octet_string("key", const_cast<uint8_t *>(ikm), ikm_len);
    uint8_t empty_salt = 0;
    if (!salt || salt_len == 0) { salt = &empty_salt; salt_len = 0; }
    *p++ = OSSL_PARAM_construct_octet_string("salt", const_cast<uint8_t *>(salt), salt_len);
    *p++ = OSSL_PARAM_construct_octet_string("info", const_cast<uint8_t *>(info), info_len);
    *p = OSSL_PARAM_construct_end();
    int ret = EVP_KDF_derive(ctx, okm, okm_len, params);
    EVP_KDF_CTX_free(ctx);
    return ret == 1;
#else
    uint8_t prk[32]; unsigned int prk_len = 32;
    HMAC_CTX *hmac = HMAC_CTX_new();
    if (!hmac) return false;
    uint8_t default_salt[32] = {0};
    const uint8_t *actual_salt = salt && salt_len > 0 ? salt : default_salt;
    size_t actual_salt_len = salt && salt_len > 0 ? salt_len : 32;
    HMAC_Init_ex(hmac, actual_salt, static_cast<int>(actual_salt_len), EVP_sha256(), nullptr);
    HMAC_Update(hmac, ikm, ikm_len);
    HMAC_Final(hmac, prk, &prk_len);
    HMAC_CTX_free(hmac);
    size_t N = (okm_len + 31) / 32;
    uint8_t prev[32]; size_t done = 0;
    for (size_t i = 1; i <= N; i++)
    {
        HMAC_CTX *h = HMAC_CTX_new();
        HMAC_Init_ex(h, prk, 32, EVP_sha256(), nullptr);
        if (i > 1) HMAC_Update(h, prev, 32);
        HMAC_Update(h, info, info_len);
        uint8_t c = static_cast<uint8_t>(i);
        HMAC_Update(h, &c, 1);
        unsigned int prev_len = 32;
        HMAC_Final(h, prev, &prev_len);
        HMAC_CTX_free(h);
        size_t copy = std::min(size_t(32), okm_len - done);
        memcpy(okm + done, prev, copy);
        done += copy;
    }
    return true;
#endif
}

// ---------- HKDF expand only ----------
static bool hkdf_sha256_expand_only(const uint8_t *prk, size_t prk_len, const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len)
{
    size_t N = (okm_len + 31) / 32;
    uint8_t prev[32]; size_t done = 0;
    for (size_t i = 1; i <= N; i++)
    {
        HMAC_CTX *h = HMAC_CTX_new();
        HMAC_Init_ex(h, prk, prk_len, EVP_sha256(), nullptr);
        if (i > 1) HMAC_Update(h, prev, 32);
        HMAC_Update(h, info, info_len);
        uint8_t c = static_cast<uint8_t>(i);
        HMAC_Update(h, &c, 1);
        unsigned int prev_len = 32;
        HMAC_Final(h, prev, &prev_len);
        HMAC_CTX_free(h);
        size_t copy = std::min(size_t(32), okm_len - done);
        memcpy(okm + done, prev, copy);
        done += copy;
    }
    return true;
}

// ---------- ChaCha20-Poly1305 encrypt ----------
static bool chacha20poly1305_encrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad, size_t aad_len, uint8_t *ciphertext, size_t &ciphertext_len)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int outl;
    if (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) != 1) goto fail;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) != 1) goto fail;
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, nonce) != 1) goto fail;
    if (aad && aad_len > 0)
        if (EVP_EncryptUpdate(ctx, nullptr, &outl, aad, static_cast<int>(aad_len)) != 1) goto fail;
    if (EVP_EncryptUpdate(ctx, ciphertext, &outl, plaintext, static_cast<int>(plaintext_len)) != 1) goto fail;
    ciphertext_len = outl;
    if (EVP_EncryptFinal_ex(ctx, ciphertext + outl, &outl) != 1) goto fail;
    ciphertext_len += outl;
    // get tag
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, ciphertext + ciphertext_len) != 1) goto fail;
    ciphertext_len += 16;
    EVP_CIPHER_CTX_free(ctx);
    return true;
fail:
    EVP_CIPHER_CTX_free(ctx);
    return false;
}

// ---------- X25519 ----------
static bool x25519_derive_public(const uint8_t secret_key[32], uint8_t public_key[32])
{
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, secret_key, 32);
    if (!pkey) return false;
    size_t len = 32;
    bool ok = (EVP_PKEY_get_raw_public_key(pkey, public_key, &len) == 1);
    EVP_PKEY_free(pkey);
    return ok;
}

// ---------- STREAM encrypt ----------
static std::vector<uint8_t> stream_encrypt(const uint8_t *stream_key, const uint8_t *plaintext, size_t plaintext_len)
{
    const size_t chunk_size = 64 * 1024;
    const size_t overhead = 16;
    const size_t enc_chunk_size = chunk_size + overhead;
    std::vector<uint8_t> out;
    uint8_t nonce[12] = {0};
    size_t offset = 0;
    while (offset < plaintext_len)
    {
        size_t remaining = plaintext_len - offset;
        size_t this_plain_len = std::min(chunk_size, remaining);
        bool is_last = (remaining <= chunk_size);
        if (is_last) nonce[11] = 0x01;
        std::vector<uint8_t> chunk(this_plain_len + overhead);
        size_t ct_len = 0;
        if (!chacha20poly1305_encrypt(stream_key, nonce, plaintext + offset, this_plain_len, nullptr, 0, chunk.data(), ct_len))
            return {};
        out.insert(out.end(), chunk.begin(), chunk.begin() + ct_len);
        // increment counter
        for (int i = 10; i >= 0; i--) { nonce[i]++; if (nonce[i] != 0) break; }
        if (is_last) break;
        offset += this_plain_len;
    }
    if (plaintext_len == 0)
    {
        // empty: emit one last chunk
        nonce[11] = 0x01;
        std::vector<uint8_t> chunk(overhead);
        size_t ct_len = 0;
        if (!chacha20poly1305_encrypt(stream_key, nonce, nullptr, 0, nullptr, 0, chunk.data(), ct_len))
            return {};
        out.insert(out.end(), chunk.begin(), chunk.begin() + ct_len);
    }
    return out;
}

// ---------- Main Encryption ----------
std::string ageEncrypt(const std::string &plaintext, const std::string &recipientPubKey, std::string *errorMsg)
{
    auto set_error = [&](const std::string &msg) -> std::string {
        if (errorMsg) *errorMsg = msg;
        return "";
    };
    // 1. Decode recipient public key
    std::string hrp;
    std::vector<uint8_t> pk_bytes;
    if (!bech32_decode(recipientPubKey, hrp, pk_bytes))
        return set_error("invalid bech32 public key");
    if (hrp != "age" || pk_bytes.size() != 32)
        return set_error("invalid age recipient public key (expected age1...)");
    // 2. Generate ephemeral X25519 keypair
    uint8_t ek[32];
    if (RAND_bytes(ek, 32) != 1) return set_error("RAND_bytes failed");
    uint8_t epk[32];
    if (!x25519_derive_public(ek, epk)) { OPENSSL_cleanse(ek, 32); return set_error("derive public key failed"); }
    // 3. X25519 shared secret
    uint8_t shared[32];
    {
        EVP_PKEY *my = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, ek, 32);
        EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, pk_bytes.data(), 32);
        if (!my || !peer) { EVP_PKEY_free(my); EVP_PKEY_free(peer); OPENSSL_cleanse(ek,32); return set_error("key setup failed"); }
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(my, nullptr);
        size_t len = 32;
        bool ok = (ctx && EVP_PKEY_derive_init(ctx)==1 && EVP_PKEY_derive_set_peer(ctx, peer)==1 && EVP_PKEY_derive(ctx, shared, &len)==1 && len==32);
        EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(my); EVP_PKEY_free(peer);
        if (!ok) { OPENSSL_cleanse(ek,32); return set_error("X25519 derive failed"); }
    }
    // 4. salt = epk || recipient_pk
    uint8_t salt[64];
    memcpy(salt, epk, 32);
    memcpy(salt + 32, pk_bytes.data(), 32);
    // 5. wrapping key
    const char *label = "age-encryption.org/v1/X25519";
    uint8_t wrapping_key[32];
    if (!hkdf_sha256(shared, 32, salt, 64, reinterpret_cast<const uint8_t *>(label), strlen(label), wrapping_key, 32))
    { OPENSSL_cleanse(ek,32); OPENSSL_cleanse(shared,32); return set_error("HKDF wrapping key failed"); }
    // 6. file key (random 16 bytes)
    uint8_t file_key[16];
    if (RAND_bytes(file_key, 16) != 1) { OPENSSL_cleanse(ek,32); return set_error("RAND_bytes failed"); }
    // 7. encrypt file key
    uint8_t zero_nonce[12] = {0};
    std::vector<uint8_t> enc_fk(16 + 16);
    size_t enc_fk_len = 0;
    if (!chacha20poly1305_encrypt(wrapping_key, zero_nonce, file_key, 16, nullptr, 0, enc_fk.data(), enc_fk_len))
    { OPENSSL_cleanse(ek,32); return set_error("encrypt file key failed"); }
    // 8. epk base64
    std::string epk_b64 = base64_raw_encode(epk, 32);
    std::string body_b64;
    // encode enc_fk as base64 (raw, no padding) for stanza body
    body_b64 = base64_raw_encode(enc_fk.data(), enc_fk.size());
    // 9. Build stanza
    std::string stanza = "-> X25519 " + epk_b64 + "\n" + body_b64 + "\n";
    // 10. raw header (up to "---")
    std::string raw_header = "age-encryption.org/v1\n" + stanza + "---";
    // 11. header MAC
    uint8_t hmac_key[32];
    const char *header_info = "header";
    if (!hkdf_sha256(file_key, 16, nullptr, 0, reinterpret_cast<const uint8_t *>(header_info), 6, hmac_key, 32))
    { OPENSSL_cleanse(ek,32); return set_error("HKDF header mac failed"); }
    uint8_t mac[32]; unsigned int mac_len = 32;
    HMAC(EVP_sha256(), hmac_key, 32, reinterpret_cast<const uint8_t *>(raw_header.data()), raw_header.size(), mac, &mac_len);
    OPENSSL_cleanse(hmac_key, sizeof(hmac_key));
    std::string mac_b64 = base64_raw_encode(mac, 32);
    raw_header += " " + mac_b64 + "\n";
    // 12. payload nonce
    uint8_t nonce[16];
    if (RAND_bytes(nonce, 16) != 1) { OPENSSL_cleanse(ek,32); return set_error("RAND_bytes failed"); }
    // 13. stream key
    uint8_t stream_key[32];
    const char *payload_info = "payload";
    if (!hkdf_sha256(file_key, 16, nonce, 16, reinterpret_cast<const uint8_t *>(payload_info), 7, stream_key, 32))
    { OPENSSL_cleanse(ek,32); return set_error("HKDF stream key failed"); }
    // 14. stream encrypt
    std::vector<uint8_t> ct = stream_encrypt(stream_key, reinterpret_cast<const uint8_t *>(plaintext.data()), plaintext.size());
    OPENSSL_cleanse(stream_key, sizeof(stream_key));
    // 15. assemble binary
    std::vector<uint8_t> binary;
    // header text
    std::string hdr = raw_header;
    binary.insert(binary.end(), hdr.begin(), hdr.end());
    binary.insert(binary.end(), nonce, nonce + 16);
    binary.insert(binary.end(), ct.begin(), ct.end());
    // 16. armor
    std::string b64 = base64_encode(binary.data(), binary.size());
    // wrap at 64 chars
    std::string armored = "-----BEGIN AGE ENCRYPTED FILE-----\n";
    for (size_t i = 0; i < b64.size(); i += 64)
        armored += b64.substr(i, 64) + "\n";
    armored += "-----END AGE ENCRYPTED FILE-----\n";
    // cleanup
    OPENSSL_cleanse(ek, 32);
    OPENSSL_cleanse(shared, 32);
    OPENSSL_cleanse(wrapping_key, 32);
    OPENSSL_cleanse(file_key, 16);
    return armored;
}
