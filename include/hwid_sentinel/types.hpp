#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace hwid {

using FingerprintHash = std::array<std::uint8_t, 32>;

struct FingerprintParts {
    std::wstring cpu_token;
    std::wstring disk_token;
    std::wstring board_token;
};

struct LicenseData {
    std::uint32_t version = 0;
    std::uint64_t expiry_unix = 0;
    std::array<std::uint8_t, 16> nonce{};
    FingerprintHash bound_fingerprint{};
    std::vector<std::uint8_t> signature;
};

}  // namespace hwid
