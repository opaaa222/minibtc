// main.cpp - a tiny Bitcoin node in one process.
//   Part 1: self-tests against real Bitcoin test vectors (including Bitcoin's real genesis block).
//   Part 2: a demo: mine blocks, send coins, and watch cheaters get rejected.
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include "wallet.h"

using std::cout;

#define CHECK(cond, name)                                          \
    do {                                                           \
        bool ok_ = (cond);                                         \
        cout << (ok_ ? "  [ok]   " : "  [FAIL] ") << name << "\n"; \
        if (!ok_) std::exit(1);                                    \
    } while (0)

static std::string FormatMoney(int64_t sat) {
    char buf[64];
    snprintf(buf, sizeof buf, "%lld.%08lld", (long long)(sat / Params::COIN), (long long)(sat % Params::COIN));
    return buf;
}
static std::string ShortHash(const uint256& h) { return h.GetHex().substr(0, 16) + "..."; }
static std::string Verdict(bool ok, const ValidationState& st) { return ok ? "ACCEPTED" : "REJECTED (" + st.reason + ")"; }

// The public key from Satoshi's genesis block (the coins sent to it can never be spent).
static CScript GenesisOutputScript() {
    return CScript() << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f")
                     << OP_CHECKSIG;
}

static void RunSelfTests() {
    auto sha256hex = [](const std::string& s) {
        uint8_t out[32];
        SHA256((const uint8_t*)s.data(), s.size(), out);
        return HexStr(out, 32);
    };
    CHECK(sha256hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256(\"abc\")");

    uint8_t rmd[20];
    RIPEMD160((const uint8_t*)"abc", 3, rmd);
    CHECK(HexStr(rmd, 20) == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", "RIPEMD-160(\"abc\")");

    // Private key 1 is the smallest valid key: its public key is the generator point G itself.
    uint8_t one[32] = {0};
    one[31] = 1;
    CKey key;
    key.Set(one);
    CPubKey pub = key.GetPubKey();
    CHECK(HexStr(pub.vch) == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
          "secp256k1: public key of private key 1 is the generator G");
    CHECK(EncodeDestination(pub.GetID(), 0x00) == "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
          "address of private key 1 (HASH160 + Base58Check)");

    // Well-known deterministic ECDSA test vector (RFC 6979): key = 1, message = "Satoshi Nakamoto".
    uint8_t h[32];
    const std::string m = "Satoshi Nakamoto";
    SHA256((const uint8_t*)m.data(), m.size(), h);
    secp256k1::U256 r, s;
    secp256k1::Sign(secp256k1::U256::FromUint(1), h, r, s);
    uint8_t rb[32], sb[32];
    r.ToBE(rb);
    s.ToBE(sb);
    CHECK(HexStr(rb, 32) == "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8" &&
              HexStr(sb, 32) == "2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5",
          "ECDSA signature equals the known RFC 6979 vector");

    uint256 msg = Hash256(Bytes{'h', 'e', 'l', 'l', 'o'});
    Bytes sig;
    key.Sign(msg, sig);
    CHECK(pub.Verify(msg, sig), "signature verifies with the public key");
    msg.data[0] ^= 1;
    CHECK(!pub.Verify(msg, sig), "signature is rejected after changing one bit of the message");

    CHECK(GetBlockSubsidy(0) == 50 * Params::COIN && GetBlockSubsidy(Params::SUBSIDY_HALVING_INTERVAL) == 25 * Params::COIN,
          "block reward halves (50 -> 25)");

    // The real Bitcoin genesis block. If our serialization, double SHA-256, merkle tree and nBits decoding
    // are all exactly right, we reproduce the hash that every Bitcoin node in the world agrees on.
    CBlock g = CreateGenesisBlock(1231006505, 2083236893, 0x1d00ffff, 1, 50 * Params::COIN, GenesisOutputScript());
    CHECK(g.hashMerkleRoot.GetHex() == "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
          "Bitcoin genesis: merkle root (= txid of Satoshi's coinbase)");
    CHECK(g.GetHash().GetHex() == "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
          "Bitcoin genesis: block hash");
    CHECK(CheckProofOfWork(g.GetHash(), g.nBits), "Bitcoin genesis: proof of work is valid");
}

int main() {
    cout << "=== 1. Self-tests (real Bitcoin test vectors) ===\n";
    RunSelfTests();

    cout << "\n=== 2. Mini node (regtest-like: easy mining) ===\n";
    // Same genesis recipe as Bitcoin, but with our easy difficulty - so we can mine it right here.
    CBlock genesis = CreateGenesisBlock(1231006505, 0, Params::POW_BITS, 1, 50 * Params::COIN, GenesisOutputScript());
    GenerateBlock(genesis);
    CChainState chain(genesis);
    CTxMemPool mempool;
    cout << "genesis block: " << genesis.GetHash().GetHex() << "\n";

    CWallet alice, bob;
    CKeyID aliceKey = alice.GetNewKeyID();
    std::string bobAddress = EncodeDestination(bob.GetNewKeyID(), Params::PUBKEY_ADDRESS_PREFIX);
    cout << "Alice's address: " << EncodeDestination(aliceKey, Params::PUBKEY_ADDRESS_PREFIX) << "\n";
    cout << "Bob's address:   " << bobAddress << "\n";

    // Build a block from the mempool, brute-force the nonce, then validate it like any other node would.
    auto mine = [&](const CKeyID& payTo) {
        CBlock block = CreateNewBlock(chain, mempool, payTo);
        auto t0 = std::chrono::steady_clock::now();
        GenerateBlock(block);
        double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        ValidationState st;
        if (!ProcessNewBlock(chain, block, st)) {
            cout << "  block rejected: " << st.reason << "\n";
            std::exit(1);
        }
        mempool.RemoveStale(chain);
        cout << "  mined block #" << chain.Height() << "  hash " << ShortHash(block.GetHash()) << "  nonce "
             << block.nNonce << "  txs " << block.vtx.size() << "  (" << (int)ms << " ms)\n";
    };
    auto showBalances = [&]() {
        cout << "  Alice: " << FormatMoney(alice.GetBalance(chain)) << " BTC (+" << FormatMoney(alice.GetImmatureBalance(chain))
             << " immature)   Bob: " << FormatMoney(bob.GetBalance(chain)) << " BTC\n";
    };

    cout << "\n-- Alice mines 3 blocks (rewards need " << Params::COINBASE_MATURITY << " more blocks to become spendable; 100 in Bitcoin)\n";
    for (int i = 0; i < 3; ++i) mine(aliceKey);
    showBalances();

    cout << "\n-- Alice pays Bob 10 BTC (fee 0.0001 BTC)\n";
    CTransaction tx1, tx2;
    std::string err;
    if (!alice.CreateTransaction(chain, mempool, bobAddress, 10 * Params::COIN, 10000, tx1, err) ||
        !alice.CreateTransaction(chain, mempool, bobAddress, 20 * Params::COIN, 10000, tx2, err)) {  // tx2 picks the same coin
        cout << "  could not create transaction: " << err << "\n";
        return 1;
    }
    cout << "  tx1 " << ShortHash(tx1.GetHash()) << "  inputs " << tx1.vin.size() << "  outputs " << tx1.vout.size()
         << " (payment + change)\n";

    ValidationState st;
    CTransaction forged = tx1;
    forged.vout[0].nValue += 1;  // a cheater changes the amount after Alice signed
    bool ok = mempool.AcceptToMemoryPool(forged, chain, st);
    cout << "  tx1 with a changed amount:             " << Verdict(ok, st) << "\n";
    ok = mempool.AcceptToMemoryPool(tx1, chain, st);
    cout << "  tx1 (the honest one):                  " << Verdict(ok, st) << "\n";
    ok = mempool.AcceptToMemoryPool(tx2, chain, st);
    cout << "  tx2 (spends the same coin again):      " << Verdict(ok, st) << "\n";

    cout << "\n-- A miner puts tx1 into the next block\n";
    mine(aliceKey);
    showBalances();

    cout << "\n-- A cheater edits an amount inside the block that was just mined\n";
    CBlock evil = chain.Tip();
    evil.vtx[1].vout[0].nValue = 1000 * Params::COIN;
    ok = ProcessNewBlock(chain, evil, st);
    cout << "  edited block: " << Verdict(ok, st) << "\n";

    cout << "\n-- The chain\n";
    for (int h = 0; h <= chain.Height(); ++h) {
        const CBlock& b = chain.chain[h];
        cout << "  #" << h << "  hash " << ShortHash(b.GetHash()) << "  prev " << (h ? ShortHash(b.hashPrevBlock) : std::string("-"))
             << "  nonce " << b.nNonce << "  txs " << b.vtx.size() << "\n";
    }
    cout << "  UTXO set: " << chain.coins.size() << " unspent outputs\n";
    return 0;
}
