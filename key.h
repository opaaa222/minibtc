// key.h - private keys, public keys and Base58Check addresses.
// (Bitcoin Core: src/key.cpp, src/pubkey.cpp, src/base58.cpp, src/key_io.cpp)
#pragma once
#include <random>
#include "secp256k1.h"

// HASH160 of a public key (20 bytes). An address is nothing more than this hash in Base58Check form.
using CKeyID = Bytes;

// ------------------------------------------------------------------ Base58Check
inline constexpr const char* BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

inline std::string EncodeBase58(const Bytes& in) {
    size_t zeros = 0;  // every leading 0x00 byte becomes a '1'
    while (zeros < in.size() && in[zeros] == 0) ++zeros;
    std::vector<uint8_t> digits;  // base-58 digits, least significant first
    for (size_t i = zeros; i < in.size(); ++i) {
        int carry = in[i];
        for (auto& d : digits) {  // digits = digits * 256 + in[i]
            carry += d * 256;
            d = (uint8_t)(carry % 58);
            carry /= 58;
        }
        while (carry) {
            digits.push_back((uint8_t)(carry % 58));
            carry /= 58;
        }
    }
    std::string s(zeros, '1');
    for (auto it = digits.rbegin(); it != digits.rend(); ++it) s += BASE58_ALPHABET[*it];
    return s;
}

inline bool DecodeBase58(const std::string& s, Bytes& out) {
    size_t zeros = 0;
    while (zeros < s.size() && s[zeros] == '1') ++zeros;
    std::vector<uint8_t> bytes;  // base-256 digits, least significant first
    for (size_t i = zeros; i < s.size(); ++i) {
        const char* p = s[i] ? strchr(BASE58_ALPHABET, s[i]) : nullptr;
        if (!p) return false;
        int carry = (int)(p - BASE58_ALPHABET);
        for (auto& b : bytes) {  // bytes = bytes * 58 + digit
            carry += b * 58;
            b = (uint8_t)(carry & 0xff);
            carry >>= 8;
        }
        while (carry) {
            bytes.push_back((uint8_t)(carry & 0xff));
            carry >>= 8;
        }
    }
    out.assign(zeros, 0);
    out.insert(out.end(), bytes.rbegin(), bytes.rend());
    return true;
}

// Base58Check = payload + first 4 bytes of SHA256d(payload) as a typo-detecting checksum.
inline std::string EncodeBase58Check(const Bytes& payload) {
    Bytes data = payload;
    uint256 checksum = Hash256(payload);
    data.insert(data.end(), checksum.data.begin(), checksum.data.begin() + 4);
    return EncodeBase58(data);
}
inline bool DecodeBase58Check(const std::string& s, Bytes& payload) {
    Bytes data;
    if (!DecodeBase58(s, data) || data.size() < 4) return false;
    payload.assign(data.begin(), data.end() - 4);
    uint256 checksum = Hash256(payload);
    return memcmp(checksum.data.data(), &data[data.size() - 4], 4) == 0;
}

// Address = Base58Check(version byte + HASH160(pubkey)).
inline std::string EncodeDestination(const CKeyID& id, uint8_t versionByte) {
    Bytes payload{versionByte};
    payload.insert(payload.end(), id.begin(), id.end());
    return EncodeBase58Check(payload);
}
inline bool DecodeDestination(const std::string& address, uint8_t versionByte, CKeyID& id) {
    Bytes payload;
    if (!DecodeBase58Check(address, payload) || payload.size() != 21 || payload[0] != versionByte) return false;
    id.assign(payload.begin() + 1, payload.end());
    return true;
}

// ------------------------------------------------------------------ public key
class CPubKey {
public:
    Bytes vch;  // 33 bytes (compressed: 02/03 + X) or 65 bytes (uncompressed: 04 + X + Y)

    CPubKey() = default;
    explicit CPubKey(Bytes v) : vch(std::move(v)) {}

    CKeyID GetID() const { return Hash160(vch); }

    // Checks a DER signature over a 32-byte hash. Needs only the PUBLIC key - anyone can verify.
    bool Verify(const uint256& hash, const Bytes& derSig) const {
        secp256k1::U256 x, y, r, s;
        return secp256k1::ParsePubKey(vch, x, y) && secp256k1::DERDecode(derSig, r, s) &&
               secp256k1::Verify(x, y, hash.data.data(), r, s);
    }
};

// ------------------------------------------------------------------ private key
class CKey {
    secp256k1::U256 d;  // the secret number, 1 <= d < N. Whoever knows it can spend the coins.

public:
    void MakeNewKey() {
        std::random_device rd;  // fine for a demo; a real wallet needs a vetted cryptographic RNG
        uint8_t b[32];
        do {
            for (auto& x : b) x = (uint8_t)rd();
            d = secp256k1::U256::FromBE(b);
        } while (d.IsZero() || secp256k1::Cmp(d, secp256k1::N) >= 0);
    }
    void Set(const uint8_t b[32]) { d = secp256k1::U256::FromBE(b); }

    // public key = d * G  (easy to compute, practically impossible to reverse)
    CPubKey GetPubKey() const {
        secp256k1::U256 x, y;
        secp256k1::ToAffine(secp256k1::PointMul(secp256k1::Generator(), d), x, y);
        return CPubKey(secp256k1::SerializeCompressed(x, y));
    }

    bool Sign(const uint256& hash, Bytes& derSig) const {
        secp256k1::U256 r, s;
        if (!secp256k1::Sign(d, hash.data.data(), r, s)) return false;
        derSig = secp256k1::DEREncode(r, s);
        return true;
    }
};
