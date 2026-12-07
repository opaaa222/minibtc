// interpreter.h - how a coin is unlocked: the signature hash, a tiny Script interpreter and input signing.
// Only the opcodes needed for pay-to-pubkey-hash (and pay-to-pubkey) are implemented.
// (Bitcoin Core: src/script/interpreter.cpp, src/script/sign.cpp)
#pragma once
#include "primitives.h"

constexpr int SIGHASH_ALL = 1;  // "this signature commits to ALL inputs and ALL outputs"

// What exactly gets signed: a copy of the transaction where every scriptSig is empty, except the input being
// signed, which temporarily holds the scriptPubKey of the coin it spends. Then the hash type is appended.
inline uint256 SignatureHash(const CScript& scriptCode, const CTransaction& txTo, unsigned nIn, int nHashType) {
    CTransaction copy = txTo;
    for (auto& in : copy.vin) in.scriptSig.clear();
    copy.vin[nIn].scriptSig = scriptCode;
    CWriter w;
    Bytes tx = copy.Serialize();
    w.Raw(tx.data(), tx.size()).U32((uint32_t)nHashType);
    return Hash256(w.data);
}

inline bool CastToBool(const Bytes& v) {
    for (uint8_t b : v)
        if (b) return true;
    return false;
}

// sig = DER signature + 1 hash-type byte
inline bool CheckSig(Bytes sig, const Bytes& pubkey, const CScript& scriptCode, const CTransaction& tx, unsigned nIn) {
    if (sig.empty()) return false;
    int nHashType = sig.back();
    sig.pop_back();
    if (nHashType != SIGHASH_ALL) return false;  // only SIGHASH_ALL is supported here
    return CPubKey(pubkey).Verify(SignatureHash(scriptCode, tx, nIn, nHashType), sig);
}

// Runs a script on a stack machine. Data pushes put bytes on the stack; the other opcodes consume them.
inline bool EvalScript(std::vector<Bytes>& stack, const CScript& script, const CScript& scriptCode,
                       const CTransaction& tx, unsigned nIn) {
    size_t pc = 0;
    while (pc < script.size()) {
        uint8_t op = script[pc++];
        if (op >= 0x01 && op <= 0x4b) {  // push the next 'op' bytes
            if (pc + op > script.size()) return false;
            stack.emplace_back(script.begin() + pc, script.begin() + pc + op);
            pc += op;
        } else if (op == OP_PUSHDATA1) {
            if (pc >= script.size()) return false;
            size_t n = script[pc++];
            if (pc + n > script.size()) return false;
            stack.emplace_back(script.begin() + pc, script.begin() + pc + n);
            pc += n;
        } else if (op == OP_DUP) {
            if (stack.empty()) return false;
            stack.push_back(stack.back());
        } else if (op == OP_HASH160) {
            if (stack.empty()) return false;
            stack.back() = Hash160(stack.back());
        } else if (op == OP_EQUALVERIFY) {
            if (stack.size() < 2) return false;
            bool equal = stack[stack.size() - 1] == stack[stack.size() - 2];
            stack.pop_back();
            stack.pop_back();
            if (!equal) return false;
        } else if (op == OP_CHECKSIG) {
            if (stack.size() < 2) return false;
            Bytes pubkey = stack.back();
            stack.pop_back();
            Bytes sig = stack.back();
            stack.pop_back();
            stack.push_back(CheckSig(sig, pubkey, scriptCode, tx, nIn) ? Bytes{1} : Bytes{});
        } else {
            return false;  // opcode not supported in this mini interpreter
        }
    }
    return true;
}

// A coin may be spent if running scriptSig and then scriptPubKey on the same stack leaves "true" on top.
inline bool VerifyScript(const CScript& scriptSig, const CScript& scriptPubKey, const CTransaction& tx, unsigned nIn) {
    std::vector<Bytes> stack;
    if (!EvalScript(stack, scriptSig, scriptPubKey, tx, nIn)) return false;     // pushes <signature> <pubkey>
    if (!EvalScript(stack, scriptPubKey, scriptPubKey, tx, nIn)) return false;  // checks hash + signature
    return !stack.empty() && CastToBool(stack.back());
}

// Creates the scriptSig for input nIn:  <signature + hashtype> <public key>
inline bool SignInput(CTransaction& tx, unsigned nIn, const CScript& scriptPubKey, const CKey& key) {
    Bytes sig;
    if (!key.Sign(SignatureHash(scriptPubKey, tx, nIn, SIGHASH_ALL), sig)) return false;
    sig.push_back(SIGHASH_ALL);
    tx.vin[nIn].scriptSig = CScript() << sig << key.GetPubKey().vch;
    return true;
}
