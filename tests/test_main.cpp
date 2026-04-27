#include "hwid_sentinel/binding.hpp"
#include "hwid_sentinel/hwid.hpp"
#include "hwid_sentinel/license.hpp"
#include "sign_crypto.hpp"

#include <windows.h>

#include <array>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

#ifndef HWID_TEST_PRIVKEY
#define HWID_TEST_PRIVKEY L"tests/test_private.blob"
#endif

static std::wstring dirname_of(const std::wstring& p) {
    const auto slash = p.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return L".";
    return p.substr(0, slash);
}

static void fail(const char* msg) {
    std::fprintf(stderr, "FAIL: %s\n", msg);
    std::exit(1);
}

static void ok(const char* msg) {
    std::fprintf(stderr, "ok: %s\n", msg);
}

static std::uint64_t unix_now() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    return (uli.QuadPart - 116444736000000000ULL) / 10000000ULL;
}

int wmain() {
    const auto parts = hwid::collect_fingerprint_parts();
    if (parts.cpu_token.empty() && parts.disk_token.empty() && parts.board_token.empty()) fail("empty parts");
    if (!hwid::fingerprint_has_minimum_coverage(parts)) fail("minimum coverage");
    ok("collect + coverage");

    const hwid::FingerprintHash a = hwid::fingerprint_hash_from_parts(parts);
    const hwid::FingerprintHash b = hwid::fingerprint_hash_from_parts(parts);
    if (a != b) fail("fingerprint stability");
    ok("stability");

    std::vector<std::uint8_t> priv;
    std::wstring priv_path = HWID_TEST_PRIVKEY;
    if (!hwid::sign::load_private_blob(priv_path, priv) || priv.empty()) {
        wchar_t buf[MAX_PATH]{};
        DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
        if (n == 0) fail("no module path for priv key");
        const std::wstring exe(buf, buf + n);
        const std::wstring dir = dirname_of(exe);
        const std::wstring candidates[] = {dir + L"\\..\\..\\tests\\test_private.blob", dir + L"\\tests\\test_private.blob",
                                           dir + L"\\..\\..\\..\\tests\\test_private.blob"};
        for (const auto& c : candidates) {
            priv_path = c;
            if (hwid::sign::load_private_blob(priv_path, priv) && !priv.empty()) break;
        }
        if (priv.empty()) fail("load test private blob (run license_sign genkeypair and obfuscate-embed)");
    }

    wchar_t tmp[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tmp) == 0) fail("temp path");
    std::wstring lic = std::wstring(tmp) + L"hwid_sentinel_test.lic";

    std::array<std::uint8_t, 16> nonce{};
    for (int i = 0; i < 16; ++i) nonce[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(0x10 + i);

    const std::uint64_t now = unix_now();
    const std::uint64_t expiry = now + 86400 * 365;
    if (!hwid::sign::write_license_file(lic, 1, expiry, nonce, a.data(), priv)) fail("sign license");

    if (!hwid::verify_license_file(lic, a, now)) fail("verify good license");
    ok("verify good");

    {
        std::fstream f(lic, std::ios::in | std::ios::out | std::ios::binary);
        if (!f) fail("open for tamper");
        f.seekp(40, std::ios::beg);
        char ch = 0;
        f.get(ch);
        f.seekp(40, std::ios::beg);
        f.put(static_cast<char>(static_cast<unsigned char>(ch) ^ 0x55));
        f.close();
    }
    if (hwid::verify_license_file(lic, a, now)) fail("tampered should fail");
    ok("tamper");

    if (!hwid::sign::write_license_file(lic, 1, 1, nonce, a.data(), priv)) fail("resign expired");
    if (hwid::verify_license_file(lic, a, now)) fail("expired should fail");
    ok("expiry");

    if (!hwid::sign::write_license_file(lic, 1, hwid::kLicenseExpiryPerpetual, nonce, a.data(), priv))
        fail("perpetual sign");
    if (!hwid::verify_license_file(lic, a, now)) fail("perpetual verify");
    if (!hwid::verify_license_file(lic, a, 4000000000ULL)) fail("perpetual far future");
    ok("perpetual");

    DeleteFileW(lic.c_str());

    if (!hwid::detect_debugger_present()) ok("debugger probe");
    return 0;
}
