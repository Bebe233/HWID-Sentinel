#include "hwid_sentinel/key_material.hpp"
#include "hwid_sentinel/license.hpp"

#include <windows.h>
#include <wincrypt.h>

#include <cstring>
#include <fstream>
#include <vector>

#ifndef CALG_SHA_256
#define CALG_SHA_256 0x0000800e
#endif

namespace hwid {

namespace {

constexpr char kMagic[4] = {'H', 'W', 'S', '1'};

}  // namespace

std::size_t canonical_payload_size() { return 4 + 8 + 16 + 32; }

void build_canonical_payload(std::uint32_t version, std::uint64_t expiry_unix,
                             const std::array<std::uint8_t, 16>& nonce, const FingerprintHash& fp,
                             std::uint8_t* out, std::size_t out_len) {
    if (out_len < canonical_payload_size()) return;
    std::memcpy(out, &version, sizeof(version));
    std::memcpy(out + 4, &expiry_unix, sizeof(expiry_unix));
    std::memcpy(out + 12, nonce.data(), 16);
    std::memcpy(out + 28, fp.data(), 32);
}

bool parse_license_bytes(const std::uint8_t* data, std::size_t len, LicenseData& out) {
    if (len < 4 + 4 + 8 + 16 + 32 + 4) return false;
    if (std::memcmp(data, kMagic, 4) != 0) return false;
    std::size_t o = 4;
    std::memcpy(&out.version, data + o, 4);
    o += 4;
    std::memcpy(&out.expiry_unix, data + o, 8);
    o += 8;
    std::memcpy(out.nonce.data(), data + o, 16);
    o += 16;
    std::memcpy(out.bound_fingerprint.data(), data + o, 32);
    o += 32;
    std::uint32_t sig_len = 0;
    std::memcpy(&sig_len, data + o, 4);
    o += 4;
    if (sig_len == 0 || o + sig_len > len) return false;
    out.signature.assign(data + o, data + o + sig_len);
    return true;
}

static bool verify_rsa_sha256(const std::uint8_t* message, std::size_t msg_len,
                              const std::vector<std::uint8_t>& signature) {
    std::vector<std::uint8_t> blob(obfuscated_public_key_blob_size());
    if (!reassemble_public_key_blob(blob.data(), blob.size())) return false;

    HCRYPTPROV prov = 0;
    HCRYPTKEY pub_key = 0;
    HCRYPTHASH hash = 0;
    bool ok = false;

    if (!CryptAcquireContextW(&prov, nullptr, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        if (!CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            if (!CryptAcquireContextW(&prov, nullptr, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
                return false;
            }
        }
    }

    if (!CryptImportKey(prov, blob.data(), static_cast<DWORD>(blob.size()), 0, 0, &pub_key)) goto cleanup;
    if (!CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) goto cleanup;
    if (!CryptHashData(hash, message, static_cast<DWORD>(msg_len), 0)) goto cleanup;
    if (!CryptVerifySignatureA(hash, signature.data(), static_cast<DWORD>(signature.size()), pub_key, nullptr, 0))
        goto cleanup;
    ok = true;

cleanup:
    if (hash) CryptDestroyHash(hash);
    if (pub_key) CryptDestroyKey(pub_key);
    if (prov) CryptReleaseContext(prov, 0);
    SecureZeroMemory(blob.data(), blob.size());
    return ok;
}

bool verify_license_bytes(const std::uint8_t* data, std::size_t len, const FingerprintHash& current_fp,
                          std::uint64_t now_unix) {
    LicenseData lic{};
    if (!parse_license_bytes(data, len, lic)) return false;
    if (lic.version < 1) return false;
    if (lic.expiry_unix != kLicenseExpiryPerpetual && now_unix > lic.expiry_unix) return false;
    if (std::memcmp(lic.bound_fingerprint.data(), current_fp.data(), 32) != 0) return false;

    std::uint8_t canonical[64]{};
    build_canonical_payload(lic.version, lic.expiry_unix, lic.nonce, lic.bound_fingerprint, canonical,
                            sizeof(canonical));
    return verify_rsa_sha256(canonical, canonical_payload_size(), lic.signature);
}

bool verify_license_file(const std::wstring& path, const FingerprintHash& current_fp, std::uint64_t now_unix) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    const auto sz = static_cast<std::size_t>(f.tellg());
    f.seekg(0, std::ios::beg);
    if (sz < 72) return false;
    std::vector<std::uint8_t> buf(sz);
    f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(sz));
    if (!f) return false;
    return verify_license_bytes(buf.data(), buf.size(), current_fp, now_unix);
}

}  // namespace hwid
