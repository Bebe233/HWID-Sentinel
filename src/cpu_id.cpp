#include "hwid_sentinel/hwid.hpp"

#include <intrin.h>

#include <sstream>
#include <string>

namespace hwid {

bool collect_cpu_token(std::wstring& out) {
    int cpu_info[4]{};
    __cpuid(cpu_info, 0);
    const unsigned max_id = static_cast<unsigned>(cpu_info[0]);
    if (max_id == 0) {
        out.clear();
        return false;
    }
    char vendor[13]{};
    *reinterpret_cast<int*>(vendor) = cpu_info[1];
    *reinterpret_cast<int*>(vendor + 4) = cpu_info[3];
    *reinterpret_cast<int*>(vendor + 8) = cpu_info[2];
    vendor[12] = '\0';

    std::ostringstream oss;
    oss << vendor << ':';
    if (max_id >= 1) {
        __cpuid(cpu_info, 1);
        oss << std::hex << cpu_info[0] << ':' << cpu_info[3];
    }
    if (max_id >= 7) {
        int ext[4]{};
        __cpuidex(ext, 7, 0);
        oss << ':' << std::hex << ext[1];
    }
    const std::string narrow = oss.str();
    out.assign(narrow.begin(), narrow.end());
    return !out.empty();
}

}  // namespace hwid
