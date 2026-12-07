// script.h - Bitcoin Script basics: opcodes, the CScript byte container and the standard "pay to pubkey hash" template.
// (Bitcoin Core: src/script/script.h, src/script/standard.cpp)
#pragma once
#include "key.h"

enum opcodetype : uint8_t {
    OP_0 = 0x00,
    OP_PUSHDATA1 = 0x4c,  // 0x01..0x4b push that many bytes; 0x4c is "push, next byte = length"
    OP_DUP = 0x76,
    OP_EQUALVERIFY = 0x88,
    OP_HASH160 = 0xa9,
    OP_CHECKSIG = 0xac,
};

// A script is just bytes: opcodes and pushed data.
class CScript : public Bytes {
public:
    CScript() = default;
    CScript& operator<<(opcodetype op) {
        push_back(op);
        return *this;
    }
    CScript& operator<<(const Bytes& data) {  // push data (up to 255 bytes in this mini version)
        if (data.size() < OP_PUSHDATA1) {
            push_back((uint8_t)data.size());
        } else {
            push_back(OP_PUSHDATA1);
            push_back((uint8_t)data.size());
        }
        insert(end(), data.begin(), data.end());
        return *this;
    }
};

// scriptPubKey that locks coins to a public key hash (the classic "1..." address type):
//   OP_DUP OP_HASH160 <20-byte hash> OP_EQUALVERIFY OP_CHECKSIG
inline CScript GetScriptForKeyID(const CKeyID& id) {
    return CScript() << OP_DUP << OP_HASH160 << id << OP_EQUALVERIFY << OP_CHECKSIG;
}

// The reverse: is this script a pay-to-pubkey-hash script? If so, which key hash does it pay?
inline bool ExtractKeyID(const Bytes& script, CKeyID& id) {
    if (script.size() != 25 || script[0] != OP_DUP || script[1] != OP_HASH160 || script[2] != 20 ||
        script[23] != OP_EQUALVERIFY || script[24] != OP_CHECKSIG)
        return false;
    id.assign(script.begin() + 3, script.begin() + 23);
    return true;
}
