#include "manager.h"
#include <iostream>
#include <limits>
#include <stdexcept>

UserManager::~UserManager() { sodium_memzero(key.data(), key.size()); }
bool UserManager::loggedIn() const { return !username.empty(); }

void UserManager::registerUser() {
    auto name = input("Username: ", 32);
    auto path = vaultPath(name);
    if (std::filesystem::exists(path)) { std::cout << "Username already exists.\n"; return; }
    auto password = input("Master password (at least 12 characters): ", 128, true);
    if (password.size() < 12) { wipe(password); std::cout << "Password is too short.\n"; return; }
    Key newKey{};
    try {
        char hash[crypto_pwhash_STRBYTES];
        if (crypto_pwhash_str_alg(hash, password.data(), password.size(),
            crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
            crypto_pwhash_ALG_ARGON2ID13) != 0) throw std::runtime_error("Registration failed.");
        std::array<unsigned char, crypto_pwhash_SALTBYTES> salt{};
        randombytes_buf(salt.data(), salt.size());
        newKey = deriveKey(password, std::string(reinterpret_cast<char*>(salt.data()), salt.size()));
        wipe(password);
        Json file = encryptVault(Json::array(), newKey);
        file["version"] = 1;
        file["password_hash"] = hash;
        file["salt"] = hex(salt.data(), salt.size());
        writeVault(name, file);
        sodium_memzero(newKey.data(), newKey.size());
        std::cout << "Account created. Use login to open the vault.\n";
    } catch (...) { wipe(password); sodium_memzero(newKey.data(), newKey.size()); throw; }
}

void UserManager::login() {
    if (loggedIn()) { std::cout << "Log out first.\n"; return; }
    auto name = input("Username: ", 32);
    auto password = input("Master password: ", 128, true);
    try {
        auto file = readVault(name);
        auto hash = file.at("password_hash").get<std::string>();
        if (hash.size() >= crypto_pwhash_STRBYTES ||
            crypto_pwhash_str_verify(hash.c_str(), password.data(), password.size()) != 0)
            throw std::runtime_error("Login failed.");
        key = deriveKey(password, unhex(file.at("salt").get<std::string>()));
        wipe(password);
        auto entries = decryptVault(file, key);
        wipeEntries(entries);
        header = std::move(file);
        username = name;
        std::cout << "Vault unlocked.\n";
    } catch (...) {
        wipe(password);
        sodium_memzero(key.data(), key.size());
        std::cout << "Login failed: incorrect credentials or unreadable vault.\n";
    }
}

void UserManager::logout() {
    sodium_memzero(key.data(), key.size());
    username.clear();
    header.clear();
    std::cout << "Logged out.\n";
}

void UserManager::change(const std::string& command) {
    if (!loggedIn()) { std::cout << "Please log in first.\n"; return; }
    Json entries = decryptVault(header, key);
    try {
        if (command == "list") {
            std::cout << "ID | Website | Username | Password\n";
            for (const auto& e : entries)
                std::cout << e.at("id") << " | " << e.at("website").get<std::string>()
                          << " | " << e.at("username").get<std::string>() << " | ********\n";
            if (entries.empty()) std::cout << "No entries.\n";
        } else {
            std::size_t index = entries.size();
            if (command != "add") {
                auto id = input("Entry ID: ", 10);
                if (id.empty() || id.find_first_not_of("0123456789") != std::string::npos)
                    throw std::runtime_error("Invalid ID.");
                auto number = std::stoull(id);
                for (std::size_t i = 0; i < entries.size(); ++i)
                    if (entries[i].at("id").get<unsigned long long>() == number) index = i;
                if (index == entries.size()) throw std::runtime_error("Entry not found.");
            }
            if (command == "delete") entries.erase(index);
            else {
                if (entries.size() >= 1000 && command == "add") throw std::runtime_error("Vault is full.");
                unsigned long long id = 1;
                if (command == "update") id = entries[index].at("id").get<unsigned long long>();
                else for (const auto& e : entries) {
                    auto old = e.at("id").get<unsigned long long>();
                    if (old >= std::numeric_limits<unsigned long long>::max() - 1)
                        throw std::runtime_error("Invalid ID.");
                    if (old >= id) id = old + 1;
                }
                Json entry = {{"id", id}, {"website", input("Website: ")},
                              {"username", input("Account username: ")}};
                entry["password"] = input("Account password: ", 128, true);
                if (command == "add") entries.push_back(std::move(entry));
                else {
                    wipe(entries[index]["password"].get_ref<std::string&>());
                    entries[index] = std::move(entry);
                }
            }
            auto file = header;
            file.update(encryptVault(entries, key));
            writeVault(username, file);
            header = std::move(file);
            std::cout << "Vault saved.\n";
        }
        wipeEntries(entries);
    } catch (...) { wipeEntries(entries); throw; }
}
