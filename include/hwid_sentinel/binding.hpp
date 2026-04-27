#pragma once

#include "types.hpp"

#include <array>
#include <cstdint>

namespace hwid {

std::array<std::uint8_t, 32> derive_binding_key(const FingerprintHash& fp);

bool ensure_licensed(const std::wstring& license_path, const FingerprintHash& fp, std::uint64_t now_unix);

bool detect_debugger_present();

}  // namespace hwid
