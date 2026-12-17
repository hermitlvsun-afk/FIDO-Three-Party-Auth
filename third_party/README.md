# 离线构建依赖

以下源码压缩包随仓库分发，SHA256SUMS 用于校验，原始许可与子模块声明保留在各自的源码包中。

| 组件 | 来源 | 本项目用途 |
|---|---|---|
| [liboqs](https://github.com/open-quantum-safe/liboqs/tree/154ae5cc3328e26cabe4ac4fec3019e5cecb4611) | 配套 Git 仓库的 154ae5cc 提交导出，0.10.0-dev | Kyber512、768、1024 |
| [libsodium](https://libsodium.org/) | 配套稳定版源码包 1.0.19 | Ristretto255、HKDF、哈希和认证加密 |
| [OpenSSL](https://github.com/openssl/openssl/releases/tag/openssl-3.0.18) | 官方 3.0.18 源码包，已核对发布摘要 | P-256 ECDH 和 liboqs 后端 |

在源码目录执行 make deps。首次构建从本地归档解压并编译三个静态库。依赖输出仅存于 third_party/build。更换平台、工具链或依赖版本后执行 make distclean 再重建。三个版本用于复现实验，Kyber 与标准化的 ML-KEM 存在差异。部署前请评估版本维护状态和安全更新。
