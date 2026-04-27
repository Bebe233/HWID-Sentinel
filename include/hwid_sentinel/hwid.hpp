#pragma once

#include "types.hpp"

#include <string>

namespace hwid {

bool collect_cpu_token(std::wstring& out);
bool collect_disk_token(std::wstring& out);
bool collect_board_token(std::wstring& out);

FingerprintParts collect_fingerprint_parts();
FingerprintHash fingerprint_hash_from_parts(const FingerprintParts& parts);

FingerprintHash collect_fingerprint_hash();

bool fingerprint_has_minimum_coverage(const FingerprintParts& parts);

}  // namespace hwid
