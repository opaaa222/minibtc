// primitives.h - the data structures of Bitcoin: transactions, blocks, merkle tree, proof-of-work target.
// The byte layout is identical to real Bitcoin (legacy, non-SegWit format).
// (Bitcoin Core: src/primitives/transaction.h, src/primitives/block.h, src/consensus/merkle.cpp, src/pow.cpp)
#pragma once
#include "script.h"

// ------------------------------------------------------------------ consensus parameters
// We behave like Bitcoin's "regtest" mode: easy mining and short coinbase maturity.
namespace Params {
constexpr int64_t COIN = 100000000;             // 1 BTC = 100,000,000 satoshis (all amounts are integers!)
constexpr int64_t MAX_MONEY = 21000000 * COIN;  // the famous 21 million cap
constexpr int SUBSIDY_HALVING_INTERVAL = 150;   // mainnet: 210000 blocks
constexpr int COINBASE_MATURITY = 2;            // mainnet: 100 blocks
constexpr uint32_t POW_BITS = 0x1f00ffff;       // ~65,000 hashes per block (mainnet genesis: 0x1d00ffff)
constexpr uint8_t PUBKEY_ADDRESS_PREFIX = 111;  // regtest/testnet addresses start with m or n (mainnet: 0 -> '1...')
}  // namespace Params

// ------------------------------------------------------------------ serialization
// Little-endian integers and "CompactSize" (variable length) counters, exactly like the Bitcoin wire format.
class CWriter {
public:
    Bytes data;
    CWriter& U8(uint8_t v) {
        data.push_back(v);
        return *this;
    }
    CWriter& U32(uint32_t v) {
        for (int i = 0; i < 4; ++i) data.push_back((uint8_t)(v >> (8 * i)));
        return *this;
    }
    CWriter& I64(int64_t v) {
        for (int i = 0; i < 8; ++i) data.push_back((uint8_t)((uint64_t)v >> (8 * i)));
        return *this;
    }
    CWriter& Raw(const uint8_t* p, size_t n) {
        data.insert(data.end(), p, p + n);
        return *this;
    }
    CWriter& CompactSize(uint64_t n) {
        if (n < 253) {
            U8((uint8_t)n);
        } else if (n <= 0xffff) {
            U8(253).U8((uint8_t)(n & 0xff)).U8((uint8_t)(n >> 8));
        } else {
            U8(254).U32((uint32_t)n);
        }
        return *this;
    }
    CWriter& VarBytes(const Bytes& b) {  // length-prefixed byte string
        CompactSize(b.size());
        return Raw(b.data(), b.size());
    }
};

// ------------------------------------------------------------------ transactions
// A reference to one specific output of an earlier transaction ("this exact coin").
struct COutPoint {
    uint256 hash;             // txid of the transaction that created the coin
    uint32_t n = 0xffffffff;  // index of the output inside that transaction
    bool IsNull() const { return hash.IsNull() && n == 0xffffffff; }
    bool operator<(const COutPoint& o) const { return hash < o.hash || (hash == o.hash && n < o.n); }
};

struct CTxIn {
    COutPoint prevout;        // which coin is being spent
    CScript scriptSig;        // the "key": signature + public key that unlock the coin
    uint32_t nSequence = 0xffffffff;
};

struct CTxOut {
    int64_t nValue = -1;      // amount in satoshis
    CScript scriptPubKey;     // the "lock": who may spend this output later
};

struct CTransaction {
    int32_t nVersion = 1;
    std::vector<CTxIn> vin;
    std::vector<CTxOut> vout;
    uint32_t nLockTime = 0;

    // A coinbase transaction creates new coins: it has exactly one input that spends "nothing".
    bool IsCoinBase() const { return vin.size() == 1 && vin[0].prevout.IsNull(); }

    Bytes Serialize() const {
        CWriter w;
        w.U32((uint32_t)nVersion).CompactSize(vin.size());
        for (const auto& in : vin)
            w.Raw(in.prevout.hash.data.data(), 32).U32(in.prevout.n).VarBytes(in.scriptSig).U32(in.nSequence);
        w.CompactSize(vout.size());
        for (const auto& out : vout) w.I64(out.nValue).VarBytes(out.scriptPubKey);
        w.U32(nLockTime);
        return w.data;
    }
    uint256 GetHash() const { return Hash256(Serialize()); }  // the txid

    int64_t GetValueOut() const {
        int64_t total = 0;
        for (const auto& out : vout) total += out.nValue;
        return total;
    }
};

// ------------------------------------------------------------------ blocks
struct CBlockHeader {
    int32_t nVersion = 1;
    uint256 hashPrevBlock;    // links the blocks into a chain
    uint256 hashMerkleRoot;   // fingerprint of all transactions in the block
    uint32_t nTime = 0;
    uint32_t nBits = 0;       // difficulty target in compact form
    uint32_t nNonce = 0;      // the number miners change to search for a valid hash

    Bytes Serialize() const {  // always exactly 80 bytes
        CWriter w;
        w.U32((uint32_t)nVersion).Raw(hashPrevBlock.data.data(), 32).Raw(hashMerkleRoot.data.data(), 32);
        w.U32(nTime).U32(nBits).U32(nNonce);
        return w.data;
    }
    uint256 GetHash() const { return Hash256(Serialize()); }  // the block hash = SHA256d(80-byte header)
};

struct CBlock : CBlockHeader {
    std::vector<CTransaction> vtx;  // vtx[0] is always the coinbase
};

// Merkle tree: hash the txids in pairs, level by level, until one hash (the root) is left.
inline uint256 ComputeMerkleRoot(std::vector<uint256> level) {
    if (level.empty()) return uint256();
    while (level.size() > 1) {
        if (level.size() % 2) level.push_back(level.back());  // odd count: duplicate the last hash
        std::vector<uint256> next;
        for (size_t i = 0; i < level.size(); i += 2) {
            Bytes both(level[i].data.begin(), level[i].data.end());
            both.insert(both.end(), level[i + 1].data.begin(), level[i + 1].data.end());
            next.push_back(Hash256(both));
        }
        level = std::move(next);
    }
    return level[0];
}
inline uint256 BlockMerkleRoot(const CBlock& block) {
    std::vector<uint256> leaves;
    for (const auto& tx : block.vtx) leaves.push_back(tx.GetHash());
    return ComputeMerkleRoot(leaves);
}

// ------------------------------------------------------------------ proof of work
// nBits is a compact form of the 256-bit target:  target = mantissa * 256^(exponent - 3).
// A block is valid only if its hash, read as a little-endian number, is <= target.
inline bool CompactToTarget(uint32_t nBits, std::array<uint8_t, 32>& target) {
    target.fill(0);
    int exponent = nBits >> 24;
    uint32_t mantissa = nBits & 0x007fffff;
    if (mantissa == 0 || (nBits & 0x00800000)) return false;  // zero or negative target
    int shift = exponent - 3;                                 // the 3 mantissa bytes sit at index shift..shift+2
    for (int i = 0; i < 3; ++i) {
        int pos = shift + i;
        uint8_t byte = (uint8_t)((mantissa >> (8 * i)) & 0xff);
        if (pos < 0) continue;  // shifted out on the right
        if (pos > 31) {         // would overflow 256 bits
            if (byte) return false;
            continue;
        }
        target[pos] = byte;
    }
    return true;
}

inline bool CheckProofOfWork(const uint256& hash, uint32_t nBits) {
    std::array<uint8_t, 32> target;
    if (!CompactToTarget(nBits, target)) return false;
    for (int i = 31; i >= 0; --i)  // compare as little-endian 256-bit numbers (most significant byte last)
        if (hash.data[i] != target[i]) return hash.data[i] < target[i];
    return true;
}
