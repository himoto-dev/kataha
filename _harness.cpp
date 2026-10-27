#include <iostream>
#include <filesystem>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using SyncName = std::string;
using SyncPath = fs::path;

static const std::vector<char> macChars = {'/', char(0)};
static const std::vector<char> linuxChars = macChars;

static bool nameHasForbiddenChars(const std::string& name) {
    for (auto c : linuxChars) if (name.find(c) != std::string::npos) return true;
    return false;
}
static bool isReserved(const std::string& name) {
    if (name.empty()) return false;
    return name == ".." || name == ".";
}

int main() {
    const std::string root = "/home/dsh/kd_syncdir";
    struct Case { const char* label; std::string rawName; };
    std::vector<Case> cases = {
        {"plain",           "notes.txt"},
        {"dotdot",          ".."},
        {"traversal",       "../../.ssh/authorized_keys"},
        {"absolute",        "/etc/cron.d/pwn"},
        {"dot",             "."},
    };
    for (auto& c : cases) {
        SyncPath p; p /= c.rawName;
        SyncPath abs = SyncPath(root) / p;
        auto norm = abs.lexically_normal();
        bool escapes = norm.string().rfind(root,0) != 0;
        std::cout << "---- " << c.label << " ----\n"
                  << "raw        : [" << c.rawName << "]\n"
                  << "rel joined : " << p << "\n"
                  << "abs        : " << abs << "\n"
                  << "normalized : " << norm << "\n"
                  << "forbidden  : " << (nameHasForbiddenChars(c.rawName) ? "HIT" : "none") << "\n"
                  << "reserved   : " << (isReserved(c.rawName) ? "BLOCKED" : "pass") << "\n"
                  << "escapes?   : " << (escapes ? "YES" : "no") << "\n\n";
    }
    return 0;
}
