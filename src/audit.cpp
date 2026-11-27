#include "manager.h"
#include <cerrno>
#include <ctime>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace {
const char* eventName(AuditEvent event) {
    switch (event) {
        case AuditEvent::Registration: return "registration";
        case AuditEvent::Login: return "login";
        case AuditEvent::Logout: return "logout";
        case AuditEvent::Add: return "record_add";
        case AuditEvent::List: return "record_list";
        case AuditEvent::Update: return "record_update";
        case AuditEvent::Delete: return "record_delete";
        case AuditEvent::InvalidCommand: return "invalid_command";
        case AuditEvent::InputRejected: return "input_rejected";
    }
    return "unknown";
}

const char* resultName(AuditResult result) {
    return result == AuditResult::Success ? "success" : "failure";
}
}

void audit(AuditEvent event, AuditResult result) noexcept {
    try {
        const std::filesystem::path directory("logs");
        const std::filesystem::path path = directory / "security.log";
        if (std::filesystem::is_symlink(directory) || std::filesystem::is_symlink(path)) return;

        std::error_code error;
        std::filesystem::create_directory(directory, error);
        if (error || chmod(directory.c_str(), 0700) != 0) return;

        const int file = open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (file < 0) return;
        if (fchmod(file, 0600) != 0) {
            close(file);
            return;
        }

        std::time_t now = std::time(nullptr);
        std::tm utc{};
        gmtime_r(&now, &utc);
        char timestamp[32]{};
        std::strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%SZ", &utc);

        const std::string line = std::string("{\"time\":\"") + timestamp +
            "\",\"event\":\"" + eventName(event) + "\",\"result\":\"" +
            resultName(result) + "\"}\n";

        std::size_t written = 0;
        while (written < line.size()) {
            const ssize_t count = write(file, line.data() + written, line.size() - written);
            if (count > 0) written += static_cast<std::size_t>(count);
            else if (count < 0 && errno == EINTR) continue;
            else break;
        }
        close(file);
    } catch (...) {
        // Logging must not expose an internal error or stop the main operation.
    }
}
