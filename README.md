# minibtc

A tiny, readable re-implementation of the core of **Bitcoin** in about 1,500 lines of dependency-free C++17, organized like **Bitcoin Core** so you can read this first and then find your way around the real thing.

> **Educational project - do not use it with real money.** The cryptography is written from scratch for readability. It is not constant-time and has not been audited. Real Bitcoin software uses [libsecp256k1](https://github.com/bitcoin-core/secp256k1).

## What is inside

- SHA-256, RIPEMD-160 and HMAC, written from scratch (no OpenSSL)
- secp256k1 elliptic curve and ECDSA (RFC 6979 nonces, low-S rule, DER encoding)
- Base58Check addresses
- Byte-exact Bitcoin serialization of transactions and block headers
- The UTXO model, signature hashing and a small Script interpreter (pay-to-pubkey-hash)
- Merkle trees, Proof of Work with compact `nBits` targets, block rewards and halving
- Block and transaction validation, a UTXO set, a mempool with double-spend detection, a miner and a wallet
- Self-tests that **reproduce the hash of Bitcoin's real genesis block**

There is no networking: everything runs in one process, so you can follow a coin from key generation to a confirmed block with a debugger.

## Quick start

```bash
# any C++17 compiler works; -O2 matters because mining is brute force
g++ -std=c++17 -O2 main.cpp -o minibtc
./minibtc
```

or with CMake:

```bash
cmake -B build
cmake --build build
./build/minibtc
```

The program first runs the self-tests, then a demo. Addresses and nonces differ on every run because keys are random.

```
=== 2. Mini node (regtest-like: easy mining) ===
genesis block: 00000eff9505e77bcf6c9e5dc1ceeb4f9f7724355fdd0f7a814c0d6e548a9839
Alice's address: mry77dMYH8ohUsciStUz2ARetjWdbrG9f8
Bob's address:   mynpJEafU256aJEZcp9pCsKvzePergKSHC

-- Alice mines 3 blocks (rewards need 2 more blocks to become spendable; 100 in Bitcoin)
  mined block #1  hash 0000c728dc49b7e0...  nonce 65541  txs 1  (65 ms)
  mined block #2  hash 00005717602f8bb8...  nonce 36328  txs 1  (36 ms)
  mined block #3  hash 00005b7ae4b327c0...  nonce 299624  txs 1  (294 ms)
  Alice: 100.00000000 BTC (+50.00000000 immature)   Bob: 0.00000000 BTC

-- Alice pays Bob 10 BTC (fee 0.0001 BTC)
  tx1 b2f0a177e680c5d0...  inputs 1  outputs 2 (payment + change)
  tx1 with a changed amount:             REJECTED (mandatory-script-verify-flag-failed)
  tx1 (the honest one):                  ACCEPTED
  tx2 (spends the same coin again):      REJECTED (txn-mempool-conflict)

-- A miner puts tx1 into the next block
  mined block #4  hash 0000fc186feb2668...  nonce 39282  txs 2  (33 ms)
  Alice: 139.99990000 BTC (+50.00010000 immature)   Bob: 10.00000000 BTC

-- A cheater edits an amount inside the block that was just mined
  edited block: REJECTED (bad-txnmrklroot)
```

## The big picture

Bitcoin is a chain of blocks. Each block contains transactions and points to the previous block by its hash, so changing anything in the past changes every hash after it.

```
 Block #3                         Block #4
+-----------------------+        +-----------------------+
| prev   = hash(#2)     |   +--- | prev   = hash(#3)     |
| merkle = H(all txs)   |   |    | merkle = H(all txs)   |
| nBits, nonce          |   |    | nBits, nonce          |
+-----------------------+   |    +-----------------------+
| coinbase tx           |   |    | coinbase tx           |
|                       |   |    | Alice -> Bob tx       |
+-----------------------+   |    +-----------------------+
       hash(#3) ------------+
```

Three ideas make it work:

1. **Digital signatures** prove who may spend a coin (no accounts, no passwords).
2. **Hash links and Merkle trees** make history tamper-evident.
3. **Proof of Work** makes writing history expensive, so rewriting it is even more expensive.

## How it works, step by step

### 1. Keys and addresses (`secp256k1.h`, `key.h`)

- A **private key** is a random 256-bit number `d`.
- The **public key** is the curve point `d * G` (`PointMul`). Computing it is fast; going backwards is practically impossible.
- An **address** is `Base58Check(version byte + RIPEMD160(SHA256(public key)))` (`EncodeDestination`). It is a hash of the key, not the key itself.

A **signature** `(r, s)` of a message hash `z` is made with `d` and verified with only the public key `Q`:

```
sign:    k = deterministic nonce (RFC 6979)      R = k*G      r = R.x      s = (z + r*d) / k
verify:  u1 = z/s      u2 = r/s      R' = u1*G + u2*Q      valid  <=>  R'.x == r
```

Bitcoin stores signatures DER-encoded, followed by one hash-type byte (`DEREncode`, `SIGHASH_ALL`), and requires the smaller of `s` and `N - s` ("low-S").

### 2. Coins, not balances (`validation.h`)

Bitcoin has **no accounts and no balances**. The state of the system is the set of all *unspent transaction outputs* (UTXOs):

```cpp
using CCoinsMap = std::map<COutPoint, Coin>;   // (txid, output index) -> the coin
```

Your balance is simply the sum of the coins you are able to unlock (`CWallet::GetBalance`). A coin is always spent **entirely**, like a banknote, so a payment normally has a second output that returns the change to yourself.

### 3. Transactions (`primitives.h`)

```
 Alice's coin (a UTXO)             Transaction                          New coins
 +-----------------------+         +---------------------------+        +-------------------------+
 | 50 BTC                | spent   | input:  (txid, index)     |        | output 0: 10 BTC -> Bob |
 | locked to Alice's key | ------> |         + scriptSig       | -----> | output 1: 39.9999 BTC   |
 +-----------------------+         | fee = 50 - 10 - 39.9999   |        |           -> Alice      |
                                   +---------------------------+        +-------------------------+
```

- Amounts are integers in **satoshis** (1 BTC = 100,000,000), never floating point.
- The **txid** is `SHA256(SHA256(serialized transaction))`.
- The **fee** is not a field; it is `sum(inputs) - sum(outputs)` and goes to the miner.
- A **coinbase transaction** has one input that spends "nothing". It creates the block reward plus the fees.

### 4. Locking and unlocking: Script (`script.h`, `interpreter.h`)

Every output carries a small program (`scriptPubKey`) that says how it can be spent; every input carries the data that satisfies it (`scriptSig`). The standard pay-to-pubkey-hash pair:

```
scriptPubKey:  OP_DUP OP_HASH160 <hash of pubkey> OP_EQUALVERIFY OP_CHECKSIG
scriptSig:     <signature> <public key>
```

`VerifyScript` runs the `scriptSig` and then the `scriptPubKey` on one stack:

| Step             | Stack (top on the right)                         |
|------------------|--------------------------------------------------|
| push signature   | `sig`                                            |
| push public key  | `sig pubkey`                                     |
| `OP_DUP`         | `sig pubkey pubkey`                              |
| `OP_HASH160`     | `sig pubkey hash(pubkey)`                        |
| push key hash    | `sig pubkey hash(pubkey) <hash from the coin>`   |
| `OP_EQUALVERIFY` | `sig pubkey` (fails if the hashes differ)        |
| `OP_CHECKSIG`    | `true` if the signature is valid                 |

**What exactly is signed?** `SignatureHash` takes a copy of the transaction, empties every `scriptSig`, puts the `scriptPubKey` of the coin being spent into the input being signed, appends the hash type, and hashes it. The signature therefore commits to *every input and every output*: change the amount afterwards and the signature no longer matches.

### 5. The mempool (`validation.h`)

`CTxMemPool::AcceptToMemoryPool` is the gatekeeper for transactions waiting to be mined:

1. the transaction is well-formed (`CheckTransaction`)
2. it is not already known and does not spend a coin that another waiting transaction spends (double-spend detection via `setSpent`)
3. every input exists in the UTXO set, coinbase inputs are mature, every script verifies and `inputs >= outputs` (`CheckTxInputs`)

### 6. Mining and Proof of Work (`primitives.h`, `validation.h`)

`CreateNewBlock` builds a block: a coinbase paying `subsidy + fees` to the miner, followed by the mempool transactions. The block header is exactly 80 bytes:

```
version | hash of previous block | merkle root | time | nBits | nonce
```

`GenerateBlock` then tries `nonce = 0, 1, 2, ...` until `SHA256(SHA256(header))`, read as a little-endian number, is **less than or equal to the target**. There is no shortcut, only brute force.

- `nBits` is a compact form of the target: `target = mantissa * 256^(exponent - 3)` (`CompactToTarget`).
- The demo uses `0x1f00ffff`, i.e. a target of about `2^240`, so one hash in ~65,000 is valid. Bitcoin's first block used `0x1d00ffff` (~4 billion tries).
- Bitcoin prints hashes **byte-reversed**, which is why block hashes start with zeros (`uint256::GetHex`).

The **Merkle root** is built by hashing the txids in pairs, level by level, duplicating the last hash when a level has an odd count (`ComputeMerkleRoot`). Because the root is part of the header, changing any transaction changes the block hash.

### 7. Block validation (`ProcessNewBlock`)

Every node re-checks every block on its own and trusts nobody:

1. `CheckBlock`: the Proof of Work is valid, the first transaction (and only the first) is a coinbase, every transaction is well-formed, the Merkle root matches.
2. The block extends the current tip and uses the expected difficulty.
3. Every transaction is checked against the UTXO set (a block may spend coins created earlier in the same block). Inputs are spent, outputs are created.
4. The coinbase claims at most `subsidy + total fees`.
5. Only if the **whole** block is valid are the chain and the UTXO set updated (validation works on a copy).

### 8. Why cheating fails (the three attacks in the demo)

| Attack | What happens | Reject reason |
|--------|--------------|---------------|
| Change the amount of a signed transaction | the signature hash changes, so the signature no longer verifies | `mandatory-script-verify-flag-failed` |
| Spend the same coin twice | the coin is already used by a waiting transaction (or is gone from the UTXO set) | `txn-mempool-conflict` / `bad-txns-inputs-missingorspent` |
| Edit a transaction inside a mined block | the Merkle root no longer matches. Fixing the root changes the block hash, which breaks the Proof of Work. Re-mining it breaks the *next* block's `prev` link, so all later work must be redone | `bad-txnmrklroot` |

## Project layout

The names (`CTransaction`, `CBlock`, `CKey`, `CWallet`, `ProcessNewBlock`, ...) follow Bitcoin Core on purpose. Paths refer to recent Bitcoin Core releases.

| File | What it does | Bitcoin Core counterpart |
|------|--------------|--------------------------|
| `hash.h` | SHA-256, RIPEMD-160, HMAC, `uint256`, `Hash256`, `Hash160` | `src/crypto/`, `src/hash.h`, `src/uint256.h` |
| `secp256k1.h` | 256-bit math, the curve, ECDSA, RFC 6979, DER | libsecp256k1 |
| `key.h` | `CKey`, `CPubKey`, Base58Check, addresses | `src/key.cpp`, `src/pubkey.cpp`, `src/base58.cpp`, `src/key_io.cpp` |
| `script.h` | opcodes, `CScript`, pay-to-pubkey-hash template | `src/script/script.h` |
| `primitives.h` | consensus parameters, serialization, `CTransaction`, `CBlock`, Merkle tree, Proof of Work | `src/primitives/`, `src/consensus/merkle.cpp`, `src/pow.cpp` |
| `interpreter.h` | signature hash, Script interpreter, input signing | `src/script/interpreter.cpp`, `src/script/sign.cpp` |
| `validation.h` | transaction/block checks, UTXO set, chain state, mempool, miner | `src/validation.cpp`, `src/coins.h`, `src/txmempool.cpp`, `src/node/miner.cpp` |
| `wallet.h` | key storage, balances, coin selection, transaction creation | `src/wallet/` |
| `main.cpp` | self-tests and the demo | - |

Suggested reading order: `primitives.h` -> `key.h` -> `interpreter.h` -> `validation.h` -> `wallet.h` -> `main.cpp`. Read `hash.h` and `secp256k1.h` last; they are the math-heavy parts.

## Same as Bitcoin, and different

**Identical to Bitcoin:** the byte layout of transactions and block headers, txid and block hash (double SHA-256), Merkle tree rules, compact `nBits`, pay-to-pubkey-hash scripts, Base58Check, ECDSA on secp256k1 with RFC 6979, low-S and DER, `SIGHASH_ALL`, the 21 million cap and the subsidy formula. The self-tests prove the byte layout by rebuilding Satoshi's genesis block and getting hash `000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f`.

**Different on purpose** (like Bitcoin Core's `regtest` mode):

| Parameter | minibtc | Bitcoin mainnet |
|-----------|---------|-----------------|
| Halving interval | 150 blocks | 210,000 blocks |
| Coinbase maturity | 2 blocks | 100 blocks |
| Difficulty | fixed `0x1f00ffff` | retargets every 2016 blocks |
| Address prefix | 111 (`m...` / `n...`) | 0 (`1...`) |

## Self-tests

`./minibtc` starts with 11 checks. Each one uses a published value, so a wrong implementation cannot pass by accident:

- SHA-256 and RIPEMD-160 test vectors
- the public key and address of private key `1`
- a known RFC 6979 ECDSA signature, signature verification, and rejection of a modified message
- the halving rule
- Bitcoin's real genesis block: Merkle root, block hash and Proof of Work

The ECDSA code was additionally cross-checked against OpenSSL (150 random signatures in each direction).

## Limitations and ideas

Not implemented: peer-to-peer networking, saving to disk, chain reorganizations (needs undo data), difficulty retargeting, time checks, block size limits, fee and relay policy, chained unconfirmed transactions, replace-by-fee, P2SH/multisig/SegWit/Taproot, HD wallets and wallet encryption. Only `SIGHASH_ALL` and pay-to-pubkey-hash spending are supported.

Good next steps if you want to extend it: block storage on disk, difficulty retargeting, reorgs, a P2P layer, more opcodes, a command-line RPC.

## Learn more

- [Bitcoin whitepaper](https://bitcoin.org/bitcoin.pdf)
- [Bitcoin Core source code](https://github.com/bitcoin/bitcoin)
- [Mastering Bitcoin](https://github.com/bitcoinbook/bitcoinbook) (free book)
- [Bitcoin Wiki](https://en.bitcoin.it/wiki/Main_Page)
