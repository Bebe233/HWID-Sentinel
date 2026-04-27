#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace hwid {

void sha256_init(std::uint32_t state[8]);
void sha256_update(std::uint32_t state[8], std::uint64_t& bitlen, std::uint8_t buffer[64],
                   std::size_t& buflen, const void* data, std::size_t len);
void sha256_final(std::uint32_t state[8], std::uint64_t bitlen, std::uint8_t buffer[64],
                  std::size_t buflen, std::uint8_t out[32]);

void sha256(const void* data, std::size_t len, std::uint8_t out[32]);

}  // namespace hwid
