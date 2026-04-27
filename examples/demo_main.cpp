#include "hwid_sentinel/binding.hpp"
#include "hwid_sentinel/hwid.hpp"
#include "hwid_sentinel/license.hpp"

#include <windows.h>

#include <cstdio>
#include <string>

static bool simulate_business(const std::wstring &license_path, const hwid::FingerprintHash &fp,
                              std::uint64_t now_unix)
{
    if (hwid::detect_debugger_present())
    {
        std::fwprintf(stderr,
                      L"License check refused: a debugger appears to be attached "
                      L"(ensure_licensed / anti-tamper path).\n");
        return false;
    }
    if (GetFileAttributesW(license_path.c_str()) == INVALID_FILE_ATTRIBUTES)
    {
        std::fwprintf(stderr, L"License file not found or not accessible: %s\n", license_path.c_str());
        return false;
    }
    if (!hwid::verify_license_file(license_path, fp, now_unix))
    {
        std::fwprintf(stderr,
                      L"License verification failed (wrong machine fingerprint, expired, "
                      L"corrupt signature, or mismatched embedded public key).\n");
        return false;
    }
    const volatile auto k = hwid::derive_binding_key(fp);
    (void)k;
    return true;
}

int wmain(int argc, wchar_t **argv)
{
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::setvbuf(stderr, nullptr, _IONBF, 0);

    if (argc < 2)
    {
        std::fwprintf(stderr, L"Usage: hwid_demo <license.dat>\n"
                               L"       hwid_demo --fingerprint   (print 64 hex chars for license_sign)\n");
        return 2;
    }

    const std::wstring mode = argv[1];
    if (mode == L"--fingerprint" || mode == L"-f")
    {
        const auto parts = hwid::collect_fingerprint_parts();
        if (!hwid::fingerprint_has_minimum_coverage(parts))
        {
            std::fwprintf(stderr, L"Insufficient hardware coverage for fingerprint.\n");
            return 3;
        }
        const hwid::FingerprintHash fp = hwid::fingerprint_hash_from_parts(parts);
        for (std::size_t i = 0; i < fp.size(); ++i) std::wprintf(L"%02x", fp[i]);
        std::wprintf(L"\n");
        return 0;
    }

    const std::wstring lic = argv[1];
    const auto parts = hwid::collect_fingerprint_parts();
    if (!hwid::fingerprint_has_minimum_coverage(parts))
    {
        std::fwprintf(stderr, L"Insufficient hardware coverage for fingerprint.\n");
        return 3;
    }

    const hwid::FingerprintHash fp = hwid::fingerprint_hash_from_parts(parts);

    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    const std::uint64_t unix_now = (uli.QuadPart - 116444736000000000ULL) / 10000000ULL;

    if (!simulate_business(lic, fp, unix_now))
    {
        return 1;
    }

    std::fwprintf(stdout, L"Licensed OK.\n");
    return 0;
}
