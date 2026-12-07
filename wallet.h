// wallet.h - a wallet is just a bag of private keys plus the logic to find and spend the coins they unlock.
// (Bitcoin Core: src/wallet/)
#pragma once
#include "validation.h"

class CWallet {
    std::map<CKeyID, CKey> mapKeys;  // key hash -> private key (kept in memory only)

public:
    CKeyID GetNewKeyID() {
        CKey key;
        key.MakeNewKey();
        CKeyID id = key.GetPubKey().GetID();
        mapKeys[id] = key;
        return id;
    }

    // A coin is "mine" if its script pays one of my key hashes.
    bool IsMine(const CTxOut& out) const {
        CKeyID id;
        return ExtractKeyID(out.scriptPubKey, id) && mapKeys.count(id);
    }

    static bool IsMature(const Coin& coin, int tipHeight) {
        return !coin.fCoinBase || tipHeight + 1 - coin.nHeight >= Params::COINBASE_MATURITY;
    }

    // Coins that can be spent in the next block and are not already used by a waiting transaction.
    std::vector<std::pair<COutPoint, Coin>> AvailableCoins(const CChainState& cs, const CTxMemPool& pool) const {
        std::vector<std::pair<COutPoint, Coin>> result;
        for (const auto& entry : cs.coins)
            if (IsMine(entry.second.out) && IsMature(entry.second, cs.Height()) && !pool.setSpent.count(entry.first))
                result.emplace_back(entry.first, entry.second);
        return result;
    }

    int64_t GetBalance(const CChainState& cs) const {  // spendable
        int64_t total = 0;
        for (const auto& entry : cs.coins)
            if (IsMine(entry.second.out) && IsMature(entry.second, cs.Height())) total += entry.second.out.nValue;
        return total;
    }
    int64_t GetImmatureBalance(const CChainState& cs) const {  // fresh mining rewards still waiting to mature
        int64_t total = 0;
        for (const auto& entry : cs.coins)
            if (IsMine(entry.second.out) && !IsMature(entry.second, cs.Height())) total += entry.second.out.nValue;
        return total;
    }

    // Builds and signs a transaction paying 'amount' to 'address'. Picks coins until they cover amount + fee;
    // whatever is left over goes back to us as "change" (every input is spent entirely, like a banknote).
    bool CreateTransaction(const CChainState& cs, const CTxMemPool& pool, const std::string& address, int64_t amount,
                           int64_t fee, CTransaction& tx, std::string& error) {
        CKeyID dest;
        if (!DecodeDestination(address, Params::PUBKEY_ADDRESS_PREFIX, dest)) {
            error = "invalid address";
            return false;
        }
        std::vector<std::pair<COutPoint, Coin>> selected;
        int64_t total = 0;
        for (const auto& c : AvailableCoins(cs, pool)) {
            selected.push_back(c);
            total += c.second.out.nValue;
            if (total >= amount + fee) break;
        }
        if (total < amount + fee) {
            error = "insufficient funds";
            return false;
        }

        tx = CTransaction();
        for (const auto& c : selected) {
            CTxIn in;
            in.prevout = c.first;
            tx.vin.push_back(in);
        }
        tx.vout.push_back(CTxOut{amount, GetScriptForKeyID(dest)});
        int64_t change = total - amount - fee;
        if (change > 0) tx.vout.push_back(CTxOut{change, GetScriptForKeyID(GetNewKeyID())});  // fresh change address

        for (unsigned i = 0; i < selected.size(); ++i) {  // sign every input with the key that locks that coin
            const CScript& script = selected[i].second.out.scriptPubKey;
            CKeyID id;
            ExtractKeyID(script, id);
            if (!SignInput(tx, i, script, mapKeys.at(id))) {
                error = "signing failed";
                return false;
            }
        }
        return true;
    }
};
