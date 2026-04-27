#include "sign_crypto.hpp"

#include <windows.h>
#include <wincrypt.h>

#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <fstream>
#include <iostream>
#include <vector>

#ifndef CALG_SHA_256
#define CALG_SHA_256 0x0000800e
#endif

namespace {

static bool acquire_container(HCRYPTPROV& prov) {
    if (CryptAcquireContextW(&prov, nullptr, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) return true;
    if (CryptAcquireContextW(&prov, nullptr, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0)) return true;
    if (CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, CRYPT_NEWKEYSET)) return true;
    if (CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, 0)) return true;
    if (CryptAcquireContextW(&prov, nullptr, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_NEWKEYSET)) return true;
    return CryptAcquireContextW(&prov, nullptr, MS_ENHANCED_PROV_W, PROV_RSA_FULL, 0) != FALSE;
}

bool export_keypair(const std::wstring& pub_path, const std::wstring& priv_path) {
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    if (!acquire_container(prov)) {
        std::wcerr << L"CryptAcquireContext failed\n";
        return false;
    }
    if (!CryptGenKey(prov, AT_SIGNATURE, (2048 << 16) | CRYPT_EXPORTABLE, &key)) {
        std::wcerr << L"CryptGenKey failed\n";
        CryptReleaseContext(prov, 0);
        return false;
    }

    DWORD pub_len = 0;
    if (!CryptExportKey(key, 0, PUBLICKEYBLOB, 0, nullptr, &pub_len)) {
        CryptDestroyKey(key);
        CryptReleaseContext(prov, 0);
        return false;
    }
    std::vector<BYTE> pub(pub_len);
    if (!CryptExportKey(key, 0, PUBLICKEYBLOB, 0, pub.data(), &pub_len)) {
        CryptDestroyKey(key);
        CryptReleaseContext(prov, 0);
        return false;
    }

    DWORD priv_len = 0;
    if (!CryptExportKey(key, 0, PRIVATEKEYBLOB, 0, nullptr, &priv_len)) {
        CryptDestroyKey(key);
        CryptReleaseContext(prov, 0);
        return false;
    }
    std::vector<BYTE> priv(priv_len);
    if (!CryptExportKey(key, 0, PRIVATEKEYBLOB, 0, priv.data(), &priv_len)) {
        CryptDestroyKey(key);
        CryptReleaseContext(prov, 0);
        return false;
    }

    CryptDestroyKey(key);
    CryptReleaseContext(prov, 0);

    std::ofstream pf(pub_path, std::ios::binary);
    std::ofstream sf(priv_path, std::ios::binary);
    if (!pf || !sf) {
        std::wcerr << L"Failed to open output files\n";
        return false;
    }
    pf.write(reinterpret_cast<const char*>(pub.data()), static_cast<std::streamsize>(pub.size()));
    sf.write(reinterpret_cast<const char*>(priv.data()), static_cast<std::streamsize>(priv.size()));
    return static_cast<bool>(pf) && static_cast<bool>(sf);
}

static const std::uint8_t kMask[8] = {0x5c, 0xa1, 0x77, 0x3e, 0x09, 0xd4, 0x2b, 0x8f};

void print_embed_c(const std::vector<std::uint8_t>& blob) {
    const std::size_t n = blob.size();
    const std::size_t q = (n + 3) / 4;
    std::printf("/* auto: public blob size %zu */\n", n);
    std::printf("static const std::size_t kEmbeddedPubBlobSize = %zu;\n", n);
    for (unsigned c = 0; c < 4; ++c) {
        std::printf("static const std::uint8_t kObfChunk%u[] = {", c);
        for (std::size_t i = 0; i < q; ++i) {
            const std::size_t idx = c * q + i;
            const std::uint8_t raw = idx < n ? blob[idx] : 0;
            const std::uint8_t v = static_cast<std::uint8_t>(raw ^ kMask[i % 8]);
            if (i > 0) std::printf(",");
            if (i % 16 == 0) std::printf("\n  ");
            std::printf("0x%02x", v);
        }
        std::printf("\n};\n");
    }
}

bool read_file_blob(const std::wstring& path, std::vector<std::uint8_t>& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    const auto sz = static_cast<std::size_t>(f.tellg());
    f.seekg(0, std::ios::beg);
    out.resize(sz);
    f.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(sz));
    return static_cast<bool>(f);
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        std::wcerr << L"Usage:\n"
                   << L"  license_sign genkeypair <public.bin> <private.bin>\n"
                   << L"  license_sign obfuscate-embed <public.bin>\n"
                   << L"  license_sign sign <private.bin> <out.dat> <version> <expiry_unix|never|perpetual> <fp_hex64> "
                      L"[nonce_hex32]\n";
        return 1;
    }

    const std::wstring cmd = argv[1];
    if (cmd == L"genkeypair") {
        if (argc < 4) return 1;
        return export_keypair(argv[2], argv[3]) ? 0 : 2;
    }

    if (cmd == L"obfuscate-embed") {
        if (argc < 3) return 1;
        std::vector<std::uint8_t> blob;
        if (!read_file_blob(argv[2], blob) || blob.empty()) return 3;
        print_embed_c(blob);
        return 0;
    }

    if (cmd == L"sign") {
        if (argc < 7) {
            std::wcerr << L"sign needs: <private.bin> <out.dat> <version> <expiry_unix|never|perpetual> <fp_hex64> "
                          L"[nonce_hex32]\n"
                       << L"fp_hex64: 64 hex chars (SHA256 of this machine). Use: hwid_demo --fingerprint\n";
            return 1;
        }
        std::vector<std::uint8_t> priv;
        if (!hwid::sign::load_private_blob(argv[2], priv) || priv.empty()) return 4;

        const std::uint32_t version = static_cast<std::uint32_t>(_wtoi(argv[4]));
        std::uint64_t expiry = 0;
        if (_wcsicmp(argv[5], L"never") == 0 || _wcsicmp(argv[5], L"perpetual") == 0) {
            expiry = UINT64_MAX;
        } else {
            expiry = _wcstoui64(argv[5], nullptr, 10);
        }

        std::wstring fp_hex = argv[6];
        if (fp_hex.size() != 64) {
            std::wcerr << L"fingerprint hex must be 64 chars\n";
            return 5;
        }
        auto hexval = [](wchar_t c) -> int {
            if (c >= L'0' && c <= L'9') return c - L'0';
            if (c >= L'a' && c <= L'f') return 10 + (c - L'a');
            if (c >= L'A' && c <= L'F') return 10 + (c - L'A');
            return -1;
        };
        std::uint8_t fp[32]{};
        for (int i = 0; i < 32; ++i) {
            const int hi = hexval(fp_hex[static_cast<std::size_t>(i) * 2]);
            const int lo = hexval(fp_hex[static_cast<std::size_t>(i) * 2 + 1]);
            if (hi < 0 || lo < 0) return 5;
            fp[i] = static_cast<std::uint8_t>((hi << 4) | lo);
        }

        std::array<std::uint8_t, 16> nonce{};
        if (argc >= 8 && wcslen(argv[7]) >= 32) {
            std::wstring nh = argv[7];
            for (int i = 0; i < 16; ++i) {
                const int hi = hexval(nh[static_cast<std::size_t>(i) * 2]);
                const int lo = hexval(nh[static_cast<std::size_t>(i) * 2 + 1]);
                if (hi < 0 || lo < 0) return 5;
                nonce[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>((hi << 4) | lo);
            }
        } else {
            HCRYPTPROV rng_prov = 0;
            if (CryptAcquireContextW(&rng_prov, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
                CryptGenRandom(rng_prov, 16, nonce.data());
                CryptReleaseContext(rng_prov, 0);
            }
        }

        if (!hwid::sign::write_license_file(argv[3], version, expiry, nonce, fp, priv)) return 6;
        return 0;
    }

    return 1;
}
