# HWID-Sentinel

C/C++ 库与工具链：采集 Windows 硬件指纹（CPUID、物理盘序列号、WMI 主板/产品信息）、SHA256 聚合为机器指纹，并用内置混淆 RSA-2048 公钥校验授权文件 `license.dat`（`documents/plan.md` 中的方案子集）。

## 最低系统

- 目标运行时：**Windows Server 2003 / Windows XP** 级别（`_WIN32_WINNT=0x0502` 可在 CMake 中调整）。
- **SHA256 + RSA 验签**依赖增强型 CSP（如 `Microsoft Enhanced RSA and AES Cryptographic Provider`），请在真实部署环境确认已安装相应 SP/补丁。
- WMI 不可用时仍可依赖 CPU + 磁盘满足「至少两项有数据」的聚合策略。

## 构建

```text
cmake -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release
```

## 开发者：生成密钥与授权

1. 生成测试用密钥对（**勿将私钥随正式产品分发**；仓库中 `tests/test_*.blob` 仅用于自动化测试）：

   ```text
   build\Release\license_sign.exe genkeypair tests\test_public.blob tests\test_private.blob
   ```

2. 将公钥嵌入客户端（替换 `src/key_obfuscate.cpp` 中的分块数组）：

   ```text
   build\Release\license_sign.exe obfuscate-embed tests\test_public.blob
   ```

   将输出的 `kEmbeddedPubBlobSize` 与 `kObfChunk0`…`kObfChunk3` 拷贝进 `key_obfuscate.cpp`（需与 `license_sign` 中 `kMask` 一致）。

   **重要（易漏）**：保存 `key_obfuscate.cpp` 后必须**重新编译**静态库与 `hwid_demo`，否则可执行文件里仍是旧的内嵌公钥（甚至占位 0），与步骤 1 的 `test_private.blob` 不匹配，**步骤 5 验签会失败**。通常只需增量构建，不必重新跑 `cmake -B`：

   ```text
   cmake --build build --config Release
   ```

   只有在你改动了 `CMakeLists.txt`、生成器或构建目录布局时，才需要重新执行「构建」小节里的 `cmake -B build ...` 再 `cmake --build`。

3. 取得本机指纹（64 个十六进制字符，**签发时必须与 `license_sign sign` 的最后一个必选参数一致**）：

   ```text
   build\Release\hwid_demo.exe --fingerprint
   ```

4. 为用户机签发授权：

   ```text
   build\Release\license_sign.exe sign tests\test_private.blob out.lic 1 1893456000 <粘贴上一步输出的64位hex>
   ```

   若省略 `<fp_hex64>`，`sign` 会直接失败且**不会**生成有效的 `out.lic`。

   **过期时间**：`sign` 中紧跟版本号之后的参数，填 Unix 秒；**无限期**写成 `never` 或 `perpetual`（与 `hwid::kLicenseExpiryPerpetual` / `UINT64_MAX` 相同，验签时不与当前时间比较）。自行签发二进制时也可把该字段写成 `UINT64_MAX`。

   可选最后一个参数 `nonce_hex32`（32 个十六进制字符）；省略时由 `CryptGenRandom` 生成。

5. 运行示例：

   ```text
   build\Release\hwid_demo.exe out.lic
   ```

## 测试私钥说明

`tests/test_private.blob` 与内嵌公钥配套，仅用于 `hwid_tests` 与本地联调。**正式产品**应使用独立密钥对，且私钥仅存于签发环境。

## 杀毒与误报

高强度保护与壳/混淆可能触发启发式查杀；正式发行建议代码签名并做白名单沟通（参见 `documents/plan.md` 风险提示）。
