#include "manager.h"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace {
template <typename Operation>
void expectFailure(const Operation& operation) {
    bool failed = false;
    try { operation(); }
    catch (const std::exception&) { failed = true; }
    assert(failed);
}
}

int main() {
    assert(sodium_init() >= 0);

    assert(validText("example.com", 128));
    assert(!validText("", 128));
    assert(!validText(std::string(129, 'A'), 128));
    assert(!validText("line\nbreak", 128));
    assert(validUnsignedId("0"));
    assert(validUnsignedId("18446744073709551615"));
    assert(!validUnsignedId("-1"));
    assert(!validUnsignedId("12abc"));
    assert(!validUnsignedId("18446744073709551616"));

    const std::string binary("a\0b", 3);
    assert(unhex(hex(reinterpret_cast<const unsigned char*>(binary.data()), binary.size())) == binary);
    expectFailure([] { unhex("not-hex"); });

    std::string salt(crypto_pwhash_SALTBYTES, 'S');
    Key key = deriveKey("correct horse battery staple", salt);
    Key sameKey = deriveKey("correct horse battery staple", salt);
    Key otherKey = deriveKey("different password", salt);
    assert(key == sameKey);
    assert(key != otherKey);

    Json entries = Json::array({{{"id", 1}, {"website", "example.com"},
                                 {"username", "alice"}, {"password", "secret-value"}}});
    Json encrypted = encryptVault(entries, key);
    assert(encrypted.dump().find("secret-value") == std::string::npos);
    assert(decryptVault(encrypted, key) == entries);

    Json tampered = encrypted;
    auto& ciphertext = tampered["ciphertext"].get_ref<std::string&>();
    ciphertext[0] = ciphertext[0] == '0' ? '1' : '0';
    expectFailure([&] { decryptVault(tampered, key); });

    std::string sensitive = "memory-secret";
    wipe(sensitive);
    assert(sensitive.empty());
    wipeEntry(entries[0]);
    assert(entries[0]["website"].get<std::string>().empty());
    assert(entries[0]["username"].get<std::string>().empty());
    assert(entries[0]["password"].get<std::string>().empty());

    assert(vaultPath("valid_User-1") == std::filesystem::path("data/valid_User-1.json"));
    expectFailure([] { vaultPath("../outside"); });
    expectFailure([] { vaultPath("user/name"); });
    expectFailure([] { vaultPath(std::string(33, 'a')); });

    const auto original = std::filesystem::current_path();
    const auto testDirectory = original / "test-output";
    std::filesystem::remove_all(testDirectory);
    std::filesystem::create_directory(testDirectory);
    std::filesystem::current_path(testDirectory);

    Json file = encrypted;
    file["version"] = 1;
    writeVault("test_user", file);
    assert(readVault("test_user")["ciphertext"] == encrypted["ciphertext"]);

    audit(AuditEvent::Login, AuditResult::Failure);
    std::ifstream log("logs/security.log");
    const std::string logText((std::istreambuf_iterator<char>(log)),
                              std::istreambuf_iterator<char>());
    assert(logText.find("\"event\":\"login\"") != std::string::npos);
    assert(logText.find("\"result\":\"failure\"") != std::string::npos);
    assert(logText.find("memory-secret") == std::string::npos);
    assert(logText.find("secret-value") == std::string::npos);

    std::filesystem::current_path(original);
    std::filesystem::remove_all(testDirectory);
    sodium_memzero(key.data(), key.size());
    sodium_memzero(sameKey.data(), sameKey.size());
    sodium_memzero(otherKey.data(), otherKey.size());
    std::cout << "All password manager tests passed.\n";
}
