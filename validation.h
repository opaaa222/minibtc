// validation.h - the consensus rules: checking transactions and blocks, the UTXO set, the mempool and mining.
// (Bitcoin Core: src/consensus/tx_check.cpp, src/validation.cpp, src/coins.h, src/txmempool.cpp, src/node/miner.cpp)
#pragma once
#include <algorithm>
#include <ctime>
#include <map>
#include <set>
#include "interpreter.h"

// Why something was rejected (same strings Bitcoin Core uses where possible).
struct ValidationState {
    std::string reason;
    bool Invalid(const std::string& r) {
        reason = r;
        return false;
    }
};

// New coins per block. Halves every SUBSIDY_HALVING_INTERVAL blocks: 50, 25, 12.5, ...
inline int64_t GetBlockSubsidy(int nHeight) {
    int halvings = nHeight / Params::SUBSIDY_HALVING_INTERVAL;
    if (halvings >= 64) return 0;
    return (50 * Params::COIN) >> halvings;
}

// The very first block. Same recipe as Bitcoin's genesis block (including the newspaper headline).
inline CBlock CreateGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, int64_t reward,
                                 const CScript& outputScript) {
    const std::string headline = "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks";
    CTransaction coinbase;
    coinbase.vin.resize(1);  // prevout stays null = "coinbase"
    coinbase.vin[0].scriptSig = CScript() << ParseHex("ffff001d") << Bytes{4} << Bytes(headline.begin(), headline.end());
    coinbase.vout.resize(1);
    coinbase.vout[0].nValue = reward;
    coinbase.vout[0].scriptPubKey = outputScript;
    CBlock genesis;
    genesis.nVersion = nVersion;
    genesis.nTime = nTime;
    genesis.nBits = nBits;
    genesis.nNonce = nNonce;
    genesis.vtx.push_back(coinbase);
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    return genesis;
}

// ------------------------------------------------------------------ the UTXO set
// A "coin" is an unspent transaction output. Bitcoin does NOT store account balances:
// the set of all unspent outputs IS the state of the system. Balance = sum of the coins you can unlock.
struct Coin {
    CTxOut out;
    int nHeight = 0;       // block height where it was created
    bool fCoinBase = false;
};
using CCoinsMap = std::map<COutPoint, Coin>;

// ------------------------------------------------------------------ transaction checks
// Context-free checks (look only at the transaction itself).
inline bool CheckTransaction(const CTransaction& tx, ValidationState& state) {
    if (tx.vin.empty()) return state.Invalid("bad-txns-vin-empty");
    if (tx.vout.empty()) return state.Invalid("bad-txns-vout-empty");
    int64_t total = 0;
    for (const auto& out : tx.vout) {
        if (out.nValue < 0 || out.nValue > Params::MAX_MONEY) return state.Invalid("bad-txns-vout-range");
        total += out.nValue;
        if (total > Params::MAX_MONEY) return state.Invalid("bad-txns-txouttotal-toolarge");
    }
    std::set<COutPoint> seen;
    for (const auto& in : tx.vin)
        if (!seen.insert(in.prevout).second) return state.Invalid("bad-txns-inputs-duplicate");
    if (tx.IsCoinBase()) {
        if (tx.vin[0].scriptSig.size() < 2 || tx.vin[0].scriptSig.size() > 100) return state.Invalid("bad-cb-length");
    } else {
        for (const auto& in : tx.vin)
            if (in.prevout.IsNull()) return state.Invalid("bad-txns-prevout-null");
    }
    return true;
}

// Checks a normal transaction against the UTXO set: the coins must exist, be mature, be unlocked by valid
// signatures, and the inputs must be worth at least as much as the outputs. The difference is the fee.
inline bool CheckTxInputs(const CTransaction& tx, const CCoinsMap& coins, int nSpendHeight, int64_t& fee,
                          ValidationState& state) {
    int64_t valueIn = 0;
    for (unsigned i = 0; i < tx.vin.size(); ++i) {
        auto it = coins.find(tx.vin[i].prevout);
        if (it == coins.end()) return state.Invalid("bad-txns-inputs-missingorspent");
        const Coin& coin = it->second;
        if (coin.fCoinBase && nSpendHeight - coin.nHeight < Params::COINBASE_MATURITY)
            return state.Invalid("bad-txns-premature-spend-of-coinbase");
        if (!VerifyScript(tx.vin[i].scriptSig, coin.out.scriptPubKey, tx, i))
            return state.Invalid("mandatory-script-verify-flag-failed");
        valueIn += coin.out.nValue;
        if (valueIn > Params::MAX_MONEY) return state.Invalid("bad-txns-inputvalues-outofrange");
    }
    if (valueIn < tx.GetValueOut()) return state.Invalid("bad-txns-in-belowout");
    fee = valueIn - tx.GetValueOut();
    return true;
}

// ------------------------------------------------------------------ block checks
// Context-free checks (look only at the block itself).
inline bool CheckBlock(const CBlock& block, ValidationState& state) {
    if (!CheckProofOfWork(block.GetHash(), block.nBits)) return state.Invalid("high-hash");
    if (block.vtx.empty() || !block.vtx[0].IsCoinBase()) return state.Invalid("bad-cb-missing");
    for (size_t i = 1; i < block.vtx.size(); ++i)
        if (block.vtx[i].IsCoinBase()) return state.Invalid("bad-cb-multiple");
    for (const auto& tx : block.vtx)
        if (!CheckTransaction(tx, state)) return false;
    if (BlockMerkleRoot(block) != block.hashMerkleRoot) return state.Invalid("bad-txnmrklroot");
    return true;
}

// ------------------------------------------------------------------ the active chain + UTXO set
class CChainState {
public:
    std::vector<CBlock> chain;  // chain[h] is the block at height h
    CCoinsMap coins;            // the UTXO set (Bitcoin Core keeps it in LevelDB)

    // Like in Bitcoin, the genesis coinbase is not added to the UTXO set (it can never be spent).
    explicit CChainState(const CBlock& genesis) { chain.push_back(genesis); }

    int Height() const { return (int)chain.size() - 1; }
    const CBlock& Tip() const { return chain.back(); }
};

// Validates a block and, if everything is fine, appends it to the chain and updates the UTXO set.
// (No reorganizations, no retargeting and no disk storage in this mini version.)
inline bool ProcessNewBlock(CChainState& cs, const CBlock& block, ValidationState& state) {
    if (!CheckBlock(block, state)) return false;
    if (block.hashPrevBlock != cs.Tip().GetHash()) return state.Invalid("prev-blk-not-found");
    if (block.nBits != Params::POW_BITS) return state.Invalid("bad-diffbits");

    int nHeight = cs.Height() + 1;
    CCoinsMap view = cs.coins;  // work on a copy and commit only if the WHOLE block is valid
    int64_t fees = 0;
    for (size_t i = 0; i < block.vtx.size(); ++i) {
        const CTransaction& tx = block.vtx[i];
        if (i > 0) {  // spend the inputs of normal transactions
            int64_t fee = 0;
            if (!CheckTxInputs(tx, view, nHeight, fee, state)) return false;
            fees += fee;
            for (const auto& in : tx.vin) view.erase(in.prevout);
        }
        uint256 txid = tx.GetHash();  // create the new coins
        for (uint32_t n = 0; n < tx.vout.size(); ++n)
            if (!view.emplace(COutPoint{txid, n}, Coin{tx.vout[n], nHeight, i == 0}).second)
                return state.Invalid("bad-txns-BIP30");  // a coin with this id already exists
    }
    // The miner may claim the subsidy plus the fees - not one satoshi more.
    if (block.vtx[0].GetValueOut() > GetBlockSubsidy(nHeight) + fees) return state.Invalid("bad-cb-amount");

    cs.chain.push_back(block);
    cs.coins = std::move(view);
    return true;
}

// ------------------------------------------------------------------ mempool
// Valid transactions that are waiting to be mined.
class CTxMemPool {
public:
    struct Entry {
        CTransaction tx;
        int64_t fee;
    };
    std::map<uint256, Entry> mapTx;
    std::set<COutPoint> setSpent;  // coins already used by a waiting transaction (prevents double spends)

    bool AcceptToMemoryPool(const CTransaction& tx, const CChainState& cs, ValidationState& state) {
        if (!CheckTransaction(tx, state)) return false;
        if (tx.IsCoinBase()) return state.Invalid("coinbase");
        if (mapTx.count(tx.GetHash())) return state.Invalid("txn-already-in-mempool");
        for (const auto& in : tx.vin)
            if (setSpent.count(in.prevout)) return state.Invalid("txn-mempool-conflict");  // double spend!
        int64_t fee = 0;
        if (!CheckTxInputs(tx, cs.coins, cs.Height() + 1, fee, state)) return false;
        for (const auto& in : tx.vin) setSpent.insert(in.prevout);
        mapTx[tx.GetHash()] = Entry{tx, fee};
        return true;
    }

    // After a new block: drop transactions whose coins were just spent (confirmed or conflicting).
    void RemoveStale(const CChainState& cs) {
        for (auto it = mapTx.begin(); it != mapTx.end();) {
            bool stillValid = true;
            for (const auto& in : it->second.tx.vin)
                if (!cs.coins.count(in.prevout)) stillValid = false;
            it = stillValid ? std::next(it) : mapTx.erase(it);
        }
        setSpent.clear();
        for (const auto& entry : mapTx)
            for (const auto& in : entry.second.tx.vin) setSpent.insert(in.prevout);
    }
};

// ------------------------------------------------------------------ mining
// Builds a block template: coinbase (subsidy + fees paid to the miner) + all mempool transactions.
inline CBlock CreateNewBlock(const CChainState& cs, const CTxMemPool& mempool, const CKeyID& minerKey) {
    int nHeight = cs.Height() + 1;
    CBlock block;
    block.nVersion = 0x20000000;
    block.hashPrevBlock = cs.Tip().GetHash();
    block.nTime = std::max<uint32_t>((uint32_t)std::time(nullptr), cs.Tip().nTime + 1);
    block.nBits = Params::POW_BITS;

    int64_t fees = 0;
    std::vector<CTransaction> txs;
    for (const auto& entry : mempool.mapTx) {
        txs.push_back(entry.second.tx);
        fees += entry.second.fee;
    }

    CTransaction coinbase;
    coinbase.vin.resize(1);
    // Like BIP34, the coinbase script contains the block height, so every coinbase has a unique txid.
    Bytes height = {(uint8_t)nHeight, (uint8_t)(nHeight >> 8), (uint8_t)(nHeight >> 16), (uint8_t)(nHeight >> 24)};
    coinbase.vin[0].scriptSig = CScript() << height << Bytes{'m', 'i', 'n', 'i', 'b', 't', 'c'};
    coinbase.vout.resize(1);
    coinbase.vout[0].nValue = GetBlockSubsidy(nHeight) + fees;
    coinbase.vout[0].scriptPubKey = GetScriptForKeyID(minerKey);

    block.vtx.push_back(coinbase);
    block.vtx.insert(block.vtx.end(), txs.begin(), txs.end());
    block.hashMerkleRoot = BlockMerkleRoot(block);
    return block;
}

// Proof of work: try nonce = 0, 1, 2, ... until SHA256d(header) is below the target. Pure brute force.
inline bool GenerateBlock(CBlock& block) {
    Bytes header = block.Serialize();  // 80 bytes; the nonce occupies bytes 76..79
    for (uint64_t nonce = 0; nonce <= 0xffffffffULL; ++nonce) {
        for (int i = 0; i < 4; ++i) header[76 + i] = (uint8_t)(nonce >> (8 * i));
        if (CheckProofOfWork(Hash256(header), block.nBits)) {
            block.nNonce = (uint32_t)nonce;
            return true;
        }
    }
    return false;
}
