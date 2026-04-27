#include "hwid_sentinel/hwid.hpp"
#include "hwid_sentinel/sha256.hpp"

#include <vector>

namespace hwid {

FingerprintParts collect_fingerprint_parts() {
    FingerprintParts p;
    collect_cpu_token(p.cpu_token);
    collect_disk_token(p.disk_token);
    collect_board_token(p.board_token);
    return p;
}

static void append_utf16_le(const std::wstring& s, std::vector<std::uint8_t>& bin) {
    for (wchar_t c : s) {
        bin.push_back(static_cast<std::uint8_t>(c & 0xff));
        bin.push_back(static_cast<std::uint8_t>((c >> 8) & 0xff));
    }
}

FingerprintHash fingerprint_hash_from_parts(const FingerprintParts& parts) {
    std::vector<std::uint8_t> bin;
    bin.reserve(parts.cpu_token.size() * 2 + parts.disk_token.size() * 2 + parts.board_token.size() * 2 + 16);
    const char sep[] = "CPU:";
    bin.insert(bin.end(), sep, sep + sizeof(sep) - 1);
    append_utf16_le(parts.cpu_token, bin);
    const char sep2[] = "\nDISK:";
    bin.insert(bin.end(), sep2, sep2 + sizeof(sep2) - 1);
    append_utf16_le(parts.disk_token, bin);
    const char sep3[] = "\nBOARD:";
    bin.insert(bin.end(), sep3, sep3 + sizeof(sep3) - 1);
    append_utf16_le(parts.board_token, bin);

    FingerprintHash h{};
    sha256(bin.data(), bin.size(), h.data());
    return h;
}

FingerprintHash collect_fingerprint_hash() {
    return fingerprint_hash_from_parts(collect_fingerprint_parts());
}

bool fingerprint_has_minimum_coverage(const FingerprintParts& parts) {
    int n = 0;
    if (!parts.cpu_token.empty()) ++n;
    if (!parts.disk_token.empty()) ++n;
    if (!parts.board_token.empty()) ++n;
    return n >= 2;
}

}  // namespace hwid
