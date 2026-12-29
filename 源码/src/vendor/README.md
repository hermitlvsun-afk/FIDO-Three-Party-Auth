# 离线依赖与适配记录

## Bind 使用的 ProjectTempo

`tempo/` 使用 Arriaga、Barbosa、Jarecki 的 [ProjectTempo](https://github.com/afonsoarriaga/ProjectTempo/tree/fd72834bd789c644b52fe0d62b2fa3b9f34dfaec/src/pqm4/crypto_kem/tempo-a1-mlkem768/ref)（[论文](https://eprint.iacr.org/2025/1399)）。固定提交 `fd72834bd789c644b52fe0d62b2fa3b9f34dfaec`，保留上游 LICENSE。仅修改了 `params.h` 和 `samplentt.c`。

- 采用上游 `src/pqm4/crypto_kem/tempo-a1-mlkem768/ref/`，不编入固定口令和 sid 的基准测试入口 `wrapper.c` 及其 `api.h`。FIPS 202 实现来自同一提交的 `src/fips202.c` 和 `include/fips202.h`。随机数通过 liboqs 提供的 `randombytes.h` 接入。
- `src/pake/tempo.c` 调用 `initStart`、`resp` 和 `initEnd`。客户端在调用 `initEnd` 前填入随机候选密钥，标签通过时上游函数才覆盖它。
- `src/ctap.c` 在 Bind 中生成 32 字节 sid 并随第一条消息传输。线上依次为 `sid || msg1`（1248 字节）、`tag || ct`（1120 字节）、确认符（32 字节）。双方用自己的报文拼接 `tr = "CT" || sid || msg1 || tag || ct`。确认符与绑定密钥分别取 `SHAKE256("auth" || k || tr, 32)`、`SHAKE256("key" || k, 32)`，ASCII 标签不带终止符，输出长度以字节计。认证器仅在验证确认符后导出绑定密钥。
- `params.h` 按 [FIPS 203 表 2](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf#page=48) 将 A1-768 的 `KYBER_ETA1` 从 3 调为 2。`samplentt.c` 先清零输出，再用按位与生成 0 或 1 的选择位，避免有符号乘法溢出。两处修改仅用于 Bind，已保存的凭据可以复用。

## 其他依赖

构建脚本核对 SHA256SUMS 后解压离线归档。

- OpenSSL 3 的 libcrypto 由构建环境提供，首次配置通过 EVP 接口生成并验证 P-384 密钥、执行 ECDH 和 AES-256-CBC。自定义安装路径可通过环境变量 `OPENSSL_ROOT_DIR` 指定。
- [liboqs 154ae5cc](https://github.com/open-quantum-safe/liboqs/tree/154ae5cc3328e26cabe4ac4fec3019e5cecb4611) 提供随机数、Bind 确认使用的 SHAKE256 和凭据 KEM 的参考代码。
- [libsodium 1.0.19](https://libsodium.org/) 提供随机数、摘要、HKDF、HMAC、ChaCha20 伪随机扩展、认证加密和内存清理。
- build.sh 将归档中的 pqcrystals 便携参考代码复制到 build/vendor/ref，按 FIPS 203 算法 13 在种子后追加参数 k，重命名符号后分别编译 k=2、3、4。上层对外部公钥进行系数范围检查。解封装使用本地生成或经认证加密恢复的内部密钥。原始源码包保持不变。
- 此为项目自维护的研究适配，未经 FIPS 认证。只在固定长度字节数组上使用内部接口。
