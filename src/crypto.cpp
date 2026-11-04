#include "manager.h"
#include <stdexcept>

void wipe(std::string& value) {
    if (!value.empty()) sodium_memzero(value.data(), value.size());
    value.clear();
}

void wipeEntries(Json& entries) {
    for (auto& entry : entries) {
        for (const char* field : {"website", "username", "password"}) {
            if (entry.contains(field) && entry[field].is_string())
                wipe(entry[field].get_ref<std::string&>());
        }
    }
    entries.clear();
}

std::string hex(const unsigned char* data, std::size_t size) {
    std::string result(size * 2 + 1, '\0');
    sodium_bin2hex(result.data(), result.size(), data, size);
    result.resize(size * 2);
    return result;
}

std::string unhex(const std::string& value) {
    if (value.size() % 2 != 0) throw std::runtime_error("Invalid vault.");
    std::string result(value.size() / 2, '\0');
    std::size_t size = 0;
    if (sodium_hex2bin(reinterpret_cast<unsigned char*>(result.data()), result.size(),
                       value.data(), value.size(), nullptr, &size, nullptr) != 0)
        throw std::runtime_error("Invalid vault.");
    result.resize(size);
    return result;
}

Key deriveKey(const std::string& password, const std::string& salt) {
    if (salt.size() != crypto_pwhash_SALTBYTES) throw std::runtime_error("Invalid salt.");
    Key key{};
    if (crypto_pwhash(key.data(), key.size(), password.data(), password.size(),
        reinterpret_cast<const unsigned char*>(salt.data()), crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE, crypto_pwhash_ALG_ARGON2ID13) != 0)
        throw std::runtime_error("Key derivation failed.");
    return key;
}

Json encryptVault(const Json& entries, const Key& key) {
    std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> nonce{};
    randombytes_buf(nonce.data(), nonce.size());
    std::string plain = entries.dump();
    std::string cipher(plain.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES, '\0');
    crypto_aead_xchacha20poly1305_ietf_encrypt(
        reinterpret_cast<unsigned char*>(cipher.data()), nullptr,
        reinterpret_cast<const unsigned char*>(plain.data()), plain.size(),
        nullptr, 0, nullptr, nonce.data(), key.data());
    wipe(plain);
    return {{"nonce", hex(nonce.data(), nonce.size())},
            {"ciphertext", hex(reinterpret_cast<const unsigned char*>(cipher.data()), cipher.size())}};
}

Json decryptVault(const Json& file, const Key& key) {
    auto nonce = unhex(file.at("nonce").get<std::string>());
    auto cipher = unhex(file.at("ciphertext").get<std::string>());
    if (nonce.size() != crypto_aead_xchacha20poly1305_ietf_NPUBBYTES ||
        cipher.size() < crypto_aead_xchacha20poly1305_ietf_ABYTES)
        throw std::runtime_error("Invalid vault.");
    std::string plain(cipher.size(), '\0');
    unsigned long long length = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
        reinterpret_cast<unsigned char*>(plain.data()), &length, nullptr,
        reinterpret_cast<const unsigned char*>(cipher.data()), cipher.size(), nullptr, 0,
        reinterpret_cast<const unsigned char*>(nonce.data()), key.data()) != 0) {
        wipe(plain);
        throw std::runtime_error("Cannot unlock vault.");
    }
    plain.resize(static_cast<std::size_t>(length));
    try {
        Json entries = Json::parse(plain);
        wipe(plain);
        if (!entries.is_array()) throw std::runtime_error("Invalid vault.");
        for (const auto& e : entries) {
            if (!e.at("id").is_number_unsigned() || !e.at("website").is_string() ||
                !e.at("username").is_string() || !e.at("password").is_string())
                throw std::runtime_error("Invalid vault.");
        }
        return entries;
    } catch (...) { wipe(plain); throw; }
}
