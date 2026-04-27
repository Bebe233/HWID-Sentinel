#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace hwid::sign {

bool load_private_blob(const std::wstring& path, std::vector<std::uint8_t>& out);

bool sign_canonical_rsa_sha256(const std::vector<std::uint8_t>& private_blob, const std::uint8_t* canonical,
                                std::size_t canonical_len, std::vector<std::uint8_t>& signature_out);

bool write_license_file(const std::wstring& path, std::uint32_t version, std::uint64_t expiry_unix,
                        const std::array<std::uint8_t, 16>& nonce, const std::uint8_t fp_sha256[32],
                        const std::vector<std::uint8_t>& private_blob);

}  // namespace hwid::sign
