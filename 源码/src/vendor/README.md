# 离线依赖与适配记录

构建脚本核对 SHA256SUMS 后解压源码，保留归档中的许可文件。依赖版本或编译器发生变化时先保存复测结果，再执行 make distclean 和 make deps。

- [liboqs 154ae5cc](https://github.com/open-quantum-safe/liboqs/tree/154ae5cc3328e26cabe4ac4fec3019e5cecb4611) 提供随机数、SHA3、SHAKE 和参考代码。最小构建保留一个 Kyber 目标以满足旧版构建配置。应用不调用 Kyber 接口。另编译 Dilithium2/3/5、Falcon-512/1024 和 SPHINCS+-SHAKE-128f/192f/256f-simple，仅用于独立认证的签名对照实验。
- [libsodium 1.0.19](https://libsodium.org/) 提供随机数、摘要、认证加密、HMAC 和内存清理。
- build.sh 将归档中的 pqcrystals 便携参考代码复制到 build/vendor/ref，按 FIPS 203 算法 13 在种子后追加参数 k，重命名符号后分别编译 k=2、3、4。上层对外部公钥进行系数范围检查。解封装使用本地生成或经认证加密恢复的内部密钥。原始源码包保持不变。
- 此为项目自维护的研究适配，未经 FIPS 认证。只在固定长度字节数组上使用内部接口。三组均比对独立实现生成的公钥及解封装结果。512 使用 tests/fixture512.cjs（Node.js、OpenSSL 3.5），768、1024 使用 tests/fixtures.py（Python cryptography）。重新生成时随机封装会改变向量文件。日常验收直接读取随附的二进制文件，无需安装这两种工具。
