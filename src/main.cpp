#include "manager.h"
#include <iostream>
#include <stdexcept>
#include <termios.h>
#include <unistd.h>

std::string input(const std::string& prompt, std::size_t maximum, bool hidden) {
    std::cout << prompt << std::flush;
    termios original{};
    if (hidden) {
        if (tcgetattr(STDIN_FILENO, &original) != 0)
            throw std::runtime_error("Use an interactive terminal for password input.");
        auto settings = original;
        settings.c_lflag &= ~ECHO;
        if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &settings) != 0)
            throw std::runtime_error("Cannot hide password input.");
    }
    std::string value;
    bool invalid = false;
    char c;
    while (std::cin.get(c) && c != '\n') {
        if (static_cast<unsigned char>(c) < 32 || static_cast<unsigned char>(c) == 127)
            invalid = true;
        if (value.size() < maximum) value.push_back(c);
        else invalid = true;
    }
    if (hidden) {
        tcsetattr(STDIN_FILENO, TCSANOW, &original);
        std::cout << '\n';
    }
    if (!std::cin && value.empty()) throw std::runtime_error("Input ended.");
    if (invalid || !validText(value, maximum)) {
        wipe(value);
        throw std::runtime_error("Input is empty, too long or contains control characters.");
    }
    return value;
}

int main() {
    if (sodium_init() < 0) { std::cerr << "Cannot initialise encryption.\n"; return 1; }
    UserManager manager;
    std::cout << "Secure Password Manager\n"
              << "Commands: register login add list update delete logout exit\n";
    while (std::cin) {
        try {
            auto command = input("> ", 16);
            if (command == "exit") break;
            if (command == "register") manager.registerUser();
            else if (command == "login") manager.login();
            else if (command == "logout") manager.logout();
            else if (command == "add" || command == "list" || command == "update" || command == "delete")
                manager.change(command);
            else {
                audit(AuditEvent::InvalidCommand, AuditResult::Failure);
                std::cout << "Unknown command.\n";
            }
        } catch (const std::exception&) {
            audit(AuditEvent::InputRejected, AuditResult::Failure);
            std::cout << "Operation failed. Check the input and try again.\n";
        }
    }
}
