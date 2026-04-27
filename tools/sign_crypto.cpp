#include "sign_crypto.hpp"

#include <windows.h>
#include <wincrypt.h>

#include <cstring>
#include <fstream>
#include <vector>

#ifndef CALG_SHA_256
#define CALG_SHA_256 0x0000800e
#endif

namespace hwid::sign {

static bool acquire_signing_prov(HCRYPTPROV& prov) {
    if (CryptAcquireContextW(&prov, nullptr, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) return true;
    if (CryptAcquireContextW(&prov, nullptr, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0)) return true;
    if (CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, CRYPT_NEWKEYSET)) return true;
    if (CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, 0)) return true;
    if (CryptAcquireContextW(&prov, nullptr, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_NEWKEYSET)) return true;
    return CryptAcquireContextW(&prov, nullptr, MS_ENHANCED_PROV_W, PROV_RSA_FULL, 0) != FALSE;
}

bool load_private_blob(const std::wstring& path, std::vector<std::uint8_t>& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    const auto sz = static_cast<std::size_t>(f.tellg());
    f.seekg(0, std::ios::beg);
    out.resize(sz);
    f.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(sz));
    return static_cast<bool>(f);
}

bool sign_canonical_rsa_sha256(const std::vector<std::uint8_t>& private_blob, const std::uint8_t* canonical,
                                std::size_t canonical_len, std::vector<std::uint8_t>& signature_out) {
    signature_out.clear();
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    HCRYPTHASH hash = 0;
    bool ok = false;
    DWORD sig_len = 0;

    if (!acquire_signing_prov(prov)) return false;
    if (!CryptImportKey(prov, private_blob.data(), static_cast<DWORD>(private_blob.size()), 0, 0, &key))
        goto cleanup;
    if (!CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) goto cleanup;
    if (!CryptHashData(hash, canonical, static_cast<DWORD>(canonical_len), 0)) goto cleanup;
    if (!CryptSignHashW(hash, AT_SIGNATURE, nullptr, 0, nullptr, &sig_len)) goto cleanup;
    signature_out.resize(sig_len);
    if (!CryptSignHashW(hash, AT_SIGNATURE, nullptr, 0, signature_out.data(), &sig_len)) {
        signature_out.clear();
        goto cleanup;
    }
    signature_out.resize(sig_len);
    ok = true;

cleanup:
    if (hash) CryptDestroyHash(hash);
    if (key) CryptDestroyKey(key);
    if (prov) CryptReleaseContext(prov, 0);
    return ok;
}

bool write_license_file(const std::wstring& path, std::uint32_t version, std::uint64_t expiry_unix,
                        const std::array<std::uint8_t, 16>& nonce, const std::uint8_t fp_sha256[32],
                        const std::vector<std::uint8_t>& private_blob) {
    std::uint8_t canonical[64]{};
    std::memcpy(canonical, &version, 4);
    std::memcpy(canonical + 4, &expiry_unix, 8);
    std::memcpy(canonical + 12, nonce.data(), 16);
    std::memcpy(canonical + 28, fp_sha256, 32);
    const std::size_t canonical_len = 60;

    std::vector<std::uint8_t> sig;
    if (!sign_canonical_rsa_sha256(private_blob, canonical, canonical_len, sig) || sig.empty()) return false;

    std::ofstream f(path, std::ios::binary);
    if (!f) return false;
    const char magic[4] = {'H', 'W', 'S', '1'};
    f.write(magic, 4);
    f.write(reinterpret_cast<const char*>(&version), 4);
    f.write(reinterpret_cast<const char*>(&expiry_unix), 8);
    f.write(reinterpret_cast<const char*>(nonce.data()), 16);
    f.write(reinterpret_cast<const char*>(fp_sha256), 32);
    const std::uint32_t sig_len = static_cast<std::uint32_t>(sig.size());
    f.write(reinterpret_cast<const char*>(&sig_len), 4);
    f.write(reinterpret_cast<const char*>(sig.data()), static_cast<std::streamsize>(sig.size()));
    return static_cast<bool>(f);
}

}  // namespace hwid::sign
