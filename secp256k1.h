#pragma once
#include "hash.h"

namespace secp256k1 {

struct U256 {
    uint32_t w[8] = {0, 0, 0, 0, 0, 0, 0, 0};

    static U256 FromBE(const uint8_t* b) {
        U256 r;
        for (int i = 0; i < 8; ++i)
            r.w[7 - i] = (uint32_t)b[4 * i] << 24 | (uint32_t)b[4 * i + 1] << 16 | (uint32_t)b[4 * i + 2] << 8 | b[4 * i + 3];
        return r;
    }
    static U256 FromHex(const std::string& hex) { return FromBE(ParseHex(hex).data()); }
    static U256 FromUint(uint32_t v) {
        U256 r;
        r.w[0] = v;
        return r;
    }
    void ToBE(uint8_t* b) const {
        for (int i = 0; i < 8; ++i) {
            uint32_t x = w[7 - i];
            b[4 * i] = (uint8_t)(x >> 24);
            b[4 * i + 1] = (uint8_t)(x >> 16);
            b[4 * i + 2] = (uint8_t)(x >> 8);
            b[4 * i + 3] = (uint8_t)x;
        }
    }
    bool IsZero() const {
        for (uint32_t x : w)
            if (x) return false;
        return true;
    }
    bool IsOdd() const { return w[0] & 1; }
    bool Bit(int i) const { return (w[i >> 5] >> (i & 31)) & 1; }
};

inline int Cmp(const U256& a, const U256& b) {
    for (int i = 7; i >= 0; --i)
        if (a.w[i] != b.w[i]) return a.w[i] < b.w[i] ? -1 : 1;
    return 0;
}
inline uint32_t AddTo(U256& r, const U256& a, const U256& b) {  // r = a + b, returns the carry
    uint64_t carry = 0;
    for (int i = 0; i < 8; ++i) {
        carry += (uint64_t)a.w[i] + b.w[i];
        r.w[i] = (uint32_t)carry;
        carry >>= 32;
    }
    return (uint32_t)carry;
}
inline uint32_t SubTo(U256& r, const U256& a, const U256& b) {  // r = a - b, returns the borrow
    uint64_t borrow = 0;
    for (int i = 0; i < 8; ++i) {
        uint64_t d = (uint64_t)a.w[i] - b.w[i] - borrow;
        r.w[i] = (uint32_t)d;
        borrow = (d >> 63) & 1;
    }
    return (uint32_t)borrow;
}
inline U256 ShiftRight1(const U256& a) {
    U256 r;
    for (int i = 0; i < 8; ++i) r.w[i] = (a.w[i] >> 1) | (i < 7 ? a.w[i + 1] << 31 : 0);
    return r;
}

// ------------------------------------------------------------------ curve constants
// P = field prime = 2^256 - 2^32 - 977,  N = number of points on the curve (the "group order"),
// G = the generator point that everybody agrees on.
inline const U256 P = U256::FromHex("FFFFFFFF" "FFFFFFFF" "FFFFFFFF" "FFFFFFFF" "FFFFFFFF" "FFFFFFFF" "FFFFFFFE" "FFFFFC2F");
inline const U256 N = U256::FromHex("FFFFFFFF" "FFFFFFFF" "FFFFFFFF" "FFFFFFFE" "BAAEDCE6" "AF48A03B" "BFD25E8C" "D0364141");
inline const U256 GX = U256::FromHex("79BE667E" "F9DCBBAC" "55A06295" "CE870B07" "029BFCDB" "2DCE28D9" "59F2815B" "16F81798");
inline const U256 GY = U256::FromHex("483ADA77" "26A3C465" "5DA4FBFC" "0E1108A8" "FD17B448" "A6855419" "9C47D08F" "FB10D4B8");
inline const U256 SQRT_EXP = U256::FromHex("3FFFFFFF" "FFFFFFFF" "FFFFFFFF" "FFFFFFFF" "FFFFFFFF" "FFFFFFFF" "FFFFFFFF" "BFFFFF0C");  // (P+1)/4

// ------------------------------------------------------------------ arithmetic modulo P (the coordinates)
inline U256 FeAdd(const U256& a, const U256& b) {
    U256 r;
    uint32_t carry = AddTo(r, a, b);
    if (carry || Cmp(r, P) >= 0) SubTo(r, r, P);
    return r;
}
inline U256 FeSub(const U256& a, const U256& b) {
    U256 r;
    if (SubTo(r, a, b)) AddTo(r, r, P);
    return r;
}
inline U256 FeMul(const U256& a, const U256& b) {
    // 1) schoolbook multiplication: 256 bit * 256 bit = 512 bit
    uint32_t t[16] = {0};
    for (int i = 0; i < 8; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < 8; ++j) {
            uint64_t cur = (uint64_t)a.w[i] * b.w[j] + t[i + j] + carry;
            t[i + j] = (uint32_t)cur;
            carry = cur >> 32;
        }
        t[i + 8] = (uint32_t)carry;
    }


    for (int pass = 0; pass < 3; ++pass) {
        uint32_t hi[8];
        bool any = false;
        for (int i = 0; i < 8; ++i) {
            hi[i] = t[8 + i];
            t[8 + i] = 0;
            any = any || hi[i] != 0;
        }
        if (!any) break;
        uint64_t carry = 0;
        for (int i = 0; i < 8; ++i) {
            uint64_t cur = (uint64_t)t[i] + (uint64_t)hi[i] * 977 + (i ? hi[i - 1] : 0) + carry;
            t[i] = (uint32_t)cur;
            carry = cur >> 32;
        }
        uint64_t top = carry + hi[7];
        t[8] = (uint32_t)top;
        t[9] = (uint32_t)(top >> 32);
    }
    U256 r;
    for (int i = 0; i < 8; ++i) r.w[i] = t[i];
    if (Cmp(r, P) >= 0) SubTo(r, r, P);
    return r;
}
inline U256 FeSqr(const U256& a) { return FeMul(a, a); }
inline U256 FePow(const U256& base, const U256& e) {  // square-and-multiply
    U256 r = U256::FromUint(1);
    for (int i = 255; i >= 0; --i) {
        r = FeSqr(r);
        if (e.Bit(i)) r = FeMul(r, base);
    }
    return r;
}
inline U256 FeInv(const U256& a) {  // a^(P-2) = 1/a  (Fermat's little theorem)
    U256 e;
    SubTo(e, P, U256::FromUint(2));
    return FePow(a, e);
}


inline U256 AddModN(const U256& a, const U256& b) {
    U256 r;
    uint32_t carry = AddTo(r, a, b);
    if (carry || Cmp(r, N) >= 0) SubTo(r, r, N);
    return r;
}
inline U256 MulModN(const U256& a, const U256& b) {
    U256 r;
    for (int i = 255; i >= 0; --i) {
        r = AddModN(r, r);
        if (b.Bit(i)) r = AddModN(r, a);
    }
    return r;
}
inline U256 InvModN(const U256& a) {  // a^(N-2)
    U256 e, r = U256::FromUint(1);
    SubTo(e, N, U256::FromUint(2));
    for (int i = 255; i >= 0; --i) {
        r = MulModN(r, r);
        if (e.Bit(i)) r = MulModN(r, a);
    }
    return r;
}
inline U256 ReduceN(const U256& a) {
    U256 r = a;
    if (Cmp(r, N) >= 0) SubTo(r, r, N);
    return r;
}


struct JPoint {
    U256 x, y, z;
    bool IsInf() const { return z.IsZero(); }
};

inline JPoint Generator() {
    JPoint g;
    g.x = GX;
    g.y = GY;
    g.z = U256::FromUint(1);
    return g;
}

inline JPoint PointDouble(const JPoint& p) {
    if (p.IsInf() || p.y.IsZero()) return JPoint{};
    U256 ysq = FeSqr(p.y);
    U256 s = FeMul(p.x, ysq);
    s = FeAdd(s, s);
    s = FeAdd(s, s);  // S = 4*X*Y^2
    U256 xsq = FeSqr(p.x);
    U256 m = FeAdd(FeAdd(xsq, xsq), xsq);  // M = 3*X^2   (the curve has a = 0)
    JPoint r;
    r.x = FeSub(FeSqr(m), FeAdd(s, s));  // X' = M^2 - 2S
    U256 y4 = FeSqr(ysq);
    y4 = FeAdd(y4, y4);
    y4 = FeAdd(y4, y4);
    y4 = FeAdd(y4, y4);  // 8*Y^4
    r.y = FeSub(FeMul(m, FeSub(s, r.x)), y4);  // Y' = M*(S - X') - 8*Y^4
    r.z = FeMul(FeAdd(p.y, p.y), p.z);  // Z' = 2*Y*Z
    return r;
}

inline JPoint PointAdd(const JPoint& p, const JPoint& q) {
    if (p.IsInf()) return q;
    if (q.IsInf()) return p;
    U256 z1z1 = FeSqr(p.z), z2z2 = FeSqr(q.z);
    U256 u1 = FeMul(p.x, z2z2), u2 = FeMul(q.x, z1z1);
    U256 s1 = FeMul(p.y, FeMul(q.z, z2z2)), s2 = FeMul(q.y, FeMul(p.z, z1z1));
    if (Cmp(u1, u2) == 0) return Cmp(s1, s2) == 0 ? PointDouble(p) : JPoint{};  // same x: double or cancel out
    U256 h = FeSub(u2, u1), r = FeSub(s2, s1);
    U256 h2 = FeSqr(h), h3 = FeMul(h, h2), v = FeMul(u1, h2);
    JPoint t;
    t.x = FeSub(FeSub(FeSqr(r), h3), FeAdd(v, v));
    t.y = FeSub(FeMul(r, FeSub(v, t.x)), FeMul(s1, h3));
    t.z = FeMul(h, FeMul(p.z, q.z));
    return t;
}

// k * P using "double and add": walk over the bits of k from the top.
inline JPoint PointMul(const JPoint& p, const U256& k) {
    JPoint r;  // infinity
    for (int i = 255; i >= 0; --i) {
        r = PointDouble(r);
        if (k.Bit(i)) r = PointAdd(r, p);
    }
    return r;
}

inline void ToAffine(const JPoint& p, U256& x, U256& y) {
    U256 zi = FeInv(p.z);
    U256 zi2 = FeSqr(zi);
    x = FeMul(p.x, zi2);
    y = FeMul(p.y, FeMul(zi2, zi));
}

// ------------------------------------------------------------------ public key encoding
inline Bytes SerializeCompressed(const U256& x, const U256& y) {  // 33 bytes: 02/03 (parity of y) + x
    Bytes out(33);
    out[0] = y.IsOdd() ? 0x03 : 0x02;
    x.ToBE(&out[1]);
    return out;
}

// Accepts compressed (33 bytes) and uncompressed (65 bytes) keys and checks the point is on the curve.
inline bool ParsePubKey(const Bytes& v, U256& x, U256& y) {
    if (v.size() == 65 && v[0] == 0x04) {
        x = U256::FromBE(&v[1]);
        y = U256::FromBE(&v[33]);
    } else if (v.size() == 33 && (v[0] == 0x02 || v[0] == 0x03)) {
        x = U256::FromBE(&v[1]);
        if (Cmp(x, P) >= 0) return false;
        U256 rhs = FeAdd(FeMul(FeSqr(x), x), U256::FromUint(7));  // x^3 + 7
        y = FePow(rhs, SQRT_EXP);                                 // square root (works because P = 3 mod 4)
        if (y.IsOdd() != (v[0] == 0x03)) y = FeSub(U256(), y);    // choose the root with the right parity
    } else {
        return false;
    }
    if (Cmp(x, P) >= 0 || Cmp(y, P) >= 0) return false;
    return Cmp(FeSqr(y), FeAdd(FeMul(FeSqr(x), x), U256::FromUint(7))) == 0;  // y^2 == x^3 + 7 ?
}

// ------------------------------------------------------------------ ECDSA
// RFC 6979: derive the per-signature secret number k deterministically from (private key, message hash),
// so we never depend on a random number generator while signing (Bitcoin Core does the same).
inline U256 RFC6979Nonce(const U256& d, const U256& z) {
    uint8_t x[32], h[32];
    d.ToBE(x);
    z.ToBE(h);
    Bytes V(32, 0x01), K(32, 0x00);
    auto seed = [&](uint8_t separator) {
        Bytes m = V;
        m.push_back(separator);
        m.insert(m.end(), x, x + 32);
        m.insert(m.end(), h, h + 32);
        return m;
    };
    K = HMAC_SHA256(K, seed(0x00));
    V = HMAC_SHA256(K, V);
    K = HMAC_SHA256(K, seed(0x01));
    V = HMAC_SHA256(K, V);
    for (;;) {
        V = HMAC_SHA256(K, V);
        U256 k = U256::FromBE(V.data());
        if (!k.IsZero() && Cmp(k, N) < 0) return k;
        Bytes m = V;
        m.push_back(0x00);
        K = HMAC_SHA256(K, m);
        V = HMAC_SHA256(K, V);
    }
}

// Signature (r, s) of a 32-byte message hash with private key d.
inline bool Sign(const U256& d, const uint8_t hash[32], U256& r, U256& s) {
    U256 z = ReduceN(U256::FromBE(hash));
    U256 k = RFC6979Nonce(d, z);
    U256 rx, ry;
    ToAffine(PointMul(Generator(), k), rx, ry);  // R = k*G
    r = ReduceN(rx);
    if (r.IsZero()) return false;
    s = MulModN(InvModN(k), AddModN(z, MulModN(r, d)));  // s = k^-1 * (z + r*d)
    if (s.IsZero()) return false;
    if (Cmp(s, ShiftRight1(N)) > 0) SubTo(s, N, s);  // "low-S" rule: only the smaller of s and N-s is allowed
    return true;
}

inline bool Verify(const U256& qx, const U256& qy, const uint8_t hash[32], const U256& r, const U256& s) {
    if (r.IsZero() || s.IsZero() || Cmp(r, N) >= 0 || Cmp(s, N) >= 0) return false;
    U256 z = ReduceN(U256::FromBE(hash));
    U256 w = InvModN(s);
    U256 u1 = MulModN(z, w), u2 = MulModN(r, w);
    JPoint q;
    q.x = qx;
    q.y = qy;
    q.z = U256::FromUint(1);
    JPoint R = PointAdd(PointMul(Generator(), u1), PointMul(q, u2));  // R = u1*G + u2*Q
    if (R.IsInf()) return false;
    U256 rx, ry;
    ToAffine(R, rx, ry);
    return Cmp(ReduceN(rx), r) == 0;  // valid iff R.x == r
}

// ------------------------------------------------------------------ DER encoding (how signatures are stored in transactions)
inline Bytes DEREncode(const U256& r, const U256& s) {
    auto integer = [](const U256& v) {
        uint8_t b[32];
        v.ToBE(b);
        size_t i = 0;
        while (i < 31 && b[i] == 0) ++i;  // drop leading zeros
        Bytes out(b + i, b + 32);
        if (out[0] & 0x80) out.insert(out.begin(), 0x00);  // keep the number positive
        return out;
    };
    Bytes R = integer(r), S = integer(s);
    Bytes sig = {0x30, (uint8_t)(2 + R.size() + 2 + S.size()), 0x02, (uint8_t)R.size()};
    sig.insert(sig.end(), R.begin(), R.end());
    sig.push_back(0x02);
    sig.push_back((uint8_t)S.size());
    sig.insert(sig.end(), S.begin(), S.end());
    return sig;
}

inline bool DERDecode(const Bytes& sig, U256& r, U256& s) {
    if (sig.size() < 8 || sig.size() > 72 || sig[0] != 0x30 || (size_t)sig[1] != sig.size() - 2) return false;
    size_t pos = 2;
    U256* parts[2] = {&r, &s};
    for (U256* part : parts) {
        if (pos + 2 > sig.size() || sig[pos] != 0x02) return false;
        size_t len = sig[pos + 1];
        pos += 2;
        if (len == 0 || pos + len > sig.size()) return false;
        const uint8_t* p = &sig[pos];
        pos += len;
        if (p[0] & 0x80) return false;  // negative numbers are not allowed
        while (len > 1 && p[0] == 0) {  // skip the padding zero
            ++p;
            --len;
        }
        if (len > 32) return false;
        uint8_t b[32] = {0};
        memcpy(b + 32 - len, p, len);
        *part = U256::FromBE(b);
    }
    return pos == sig.size();
}

}  
