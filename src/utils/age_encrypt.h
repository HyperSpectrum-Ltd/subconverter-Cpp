#ifndef AGE_ENCRYPT_H_INCLUDED
#define AGE_ENCRYPT_H_INCLUDED

#include <string>

/// Encrypt plaintext using age (X25519 recipient). Returns armored age-encrypted string.
/// recipientPubKey: bech32 age1... public key. On failure returns empty and sets errorMsg.
std::string ageEncrypt(const std::string &plaintext, const std::string &recipientPubKey, std::string *errorMsg = nullptr);

#endif // AGE_ENCRYPT_H_INCLUDED
