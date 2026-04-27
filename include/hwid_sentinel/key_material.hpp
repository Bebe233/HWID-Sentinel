#pragma once

#include <cstddef>
#include <cstdint>

namespace hwid {

std::size_t obfuscated_public_key_blob_size();
bool reassemble_public_key_blob(std::uint8_t* out, std::size_t out_len);

}  // namespace hwid
