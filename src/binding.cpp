#include "hwid_sentinel/binding.hpp"
#include "hwid_sentinel/license.hpp"

#include <windows.h>

namespace hwid {

std::array<std::uint8_t, 32> derive_binding_key(const FingerprintHash& fp) {
    static const std::uint8_t salt[32] = {
        0x4b, 0x8e, 0x31, 0xc7, 0x92, 0x0d, 0x61, 0x5a, 0xe3, 0x44, 0x77, 0x1f, 0x09, 0xce, 0xaa, 0x55,
        0x23, 0xf8, 0x6c, 0xb1, 0x02, 0x9d, 0xef, 0x40, 0x7e, 0x15, 0xd2, 0x88, 0xfb, 0x3a, 0x66, 0x99};
    std::array<std::uint8_t, 32> k{};
    for (std::size_t i = 0; i < 32; ++i) k[i] = static_cast<std::uint8_t>(fp[i] ^ salt[i] ^ (std::uint8_t)(i * 13U));
    return k;
}

bool ensure_licensed(const std::wstring& license_path, const FingerprintHash& fp, std::uint64_t now_unix) {
    if (detect_debugger_present()) return false;
    return verify_license_file(license_path, fp, now_unix);
}

}  // namespace hwid
