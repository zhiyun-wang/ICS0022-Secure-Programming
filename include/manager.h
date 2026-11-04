#pragma once
#include <array>
#include <filesystem>
#include <string>
#include <nlohmann/json.hpp>
#include <sodium.h>

using Json = nlohmann::json;
using Key = std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_KEYBYTES>;
void wipe(std::string& value);
void wipeEntries(Json& entries);
std::string hex(const unsigned char* data, std::size_t size);
std::string unhex(const std::string& value);
Key deriveKey(const std::string& password, const std::string& salt);
Json encryptVault(const Json& entries, const Key& key);
Json decryptVault(const Json& file, const Key& key);
std::filesystem::path vaultPath(const std::string& username);
Json readVault(const std::string& username);
void writeVault(const std::string& username, const Json& file);
std::string input(const std::string& prompt, std::size_t maximum = 128, bool hidden = false);

class UserManager {
    std::string username;
    Json header;
    Key key{};
public:
    ~UserManager();
    bool loggedIn() const;
    void registerUser();
    void login();
    void logout();
    void change(const std::string& command);
};
