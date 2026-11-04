#include "manager.h"
#include <fstream>
#include <stdexcept>
#include <sys/stat.h>

std::filesystem::path vaultPath(const std::string& username) {
    if (username.empty() || username.size() > 32 ||
        username.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != std::string::npos)
        throw std::runtime_error("Use 1-32 letters, numbers, underscores or hyphens for the username.");
    return std::filesystem::path("data") / (username + ".json");
}

Json readVault(const std::string& username) {
    auto path = vaultPath(username);
    if (std::filesystem::is_symlink(path) || std::filesystem::file_size(path) > 4 * 1024 * 1024)
        throw std::runtime_error("Cannot read vault.");
    std::ifstream file(path);
    if (!file) throw std::runtime_error("Cannot read vault.");
    Json result;
    file >> result;
    if (result.at("version") != 1) throw std::runtime_error("Unsupported vault version.");
    return result;
}

void writeVault(const std::string& username, const Json& file) {
    auto path = vaultPath(username);
    if (std::filesystem::is_symlink("data")) throw std::runtime_error("Cannot save vault.");
    std::filesystem::create_directory("data");
    if (chmod("data", 0700) != 0) throw std::runtime_error("Cannot set data permissions.");
    auto temporary = path.string() + ".tmp";
    if (std::filesystem::is_symlink(path) || std::filesystem::exists(temporary) ||
        std::filesystem::is_symlink(temporary)) throw std::runtime_error("Cannot save vault.");
    try {
        std::ofstream output(temporary, std::ios::binary);
        if (!output) throw std::runtime_error("Cannot save vault.");
        if (chmod(temporary.c_str(), 0600) != 0) throw std::runtime_error("Cannot set vault permissions.");
        output << file.dump(2) << '\n';
        output.close();
        if (!output) throw std::runtime_error("Cannot save vault.");
        std::filesystem::rename(temporary, path);
    } catch (...) {
        std::filesystem::remove(temporary);
        throw;
    }
}
