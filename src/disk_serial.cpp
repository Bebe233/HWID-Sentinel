#include "hwid_sentinel/hwid.hpp"

#include <windows.h>
#include <winioctl.h>

#include <sstream>
#include <vector>

namespace hwid {

static bool query_physical_drive_serial(unsigned drive_index, std::wstring& serial_out) {
    std::wostringstream path;
    path << L"\\\\.\\PhysicalDrive" << drive_index;
    const HANDLE h = CreateFileW(path.str().c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                 OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;

    DWORD bytes = 0;
    STORAGE_DESCRIPTOR_HEADER hdr{};
    if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), &hdr, sizeof(hdr), &bytes,
                         nullptr) ||
        hdr.Size == 0) {
        CloseHandle(h);
        return false;
    }

    std::vector<std::uint8_t> buf(hdr.Size);
    if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), buf.data(),
                         static_cast<DWORD>(buf.size()), &bytes, nullptr)) {
        CloseHandle(h);
        return false;
    }
    CloseHandle(h);

    const auto* desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buf.data());
    if (desc->SerialNumberOffset == 0 || desc->SerialNumberOffset >= buf.size()) return false;

    const char* serial = reinterpret_cast<const char*>(buf.data() + desc->SerialNumberOffset);
    std::string narrow(serial);
    serial_out.assign(narrow.begin(), narrow.end());
    return !serial_out.empty();
}

bool collect_disk_token(std::wstring& out) {
    std::wostringstream acc;
    bool any = false;
    for (unsigned i = 0; i < 8; ++i) {
        std::wstring one;
        if (!query_physical_drive_serial(i, one)) continue;
        any = true;
        if (!acc.str().empty()) acc << L'|';
        acc << i << L':' << one;
    }
    out = acc.str();
    return any;
}

}  // namespace hwid
