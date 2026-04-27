#pragma once

#include "types.hpp"

#include <cstdint>
#include <string>

namespace hwid {

/** Stored in `LicenseData::expiry_unix`; skips wall-clock expiry check when verifying. */
inline constexpr std::uint64_t kLicenseExpiryPerpetual = UINT64_MAX;

bool verify_license_bytes(const std::uint8_t* data, std::size_t len, const FingerprintHash& current_fp,
                          std::uint64_t now_unix);

bool verify_license_file(const std::wstring& path, const FingerprintHash& current_fp,
                         std::uint64_t now_unix);

bool parse_license_bytes(const std::uint8_t* data, std::size_t len, LicenseData& out);

std::size_t canonical_payload_size();
void build_canonical_payload(std::uint32_t version, std::uint64_t expiry_unix,
                             const std::array<std::uint8_t, 16>& nonce,
                             const FingerprintHash& fp, std::uint8_t* out, std::size_t out_len);

}  // namespace hwid
