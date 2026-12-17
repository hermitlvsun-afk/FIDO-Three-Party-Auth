# 三方组合认证协议原型

从源码/include/fido.h 查看对外接口。provision 配置令牌 PIN，transact 执行注册或认证。单因子验证设备凭据，双因子额外验证生物特征。两个模式均使用本地 PIN 授权。当前为单进程 C11 原型。

## 三个构件

| 文件名（include 下为 .h，src 下为 .c） | 职责 |
|---|---|
| ctap | 客户端与令牌之间设置 PIN、运行 CPace、授权一条命令。对应图 8 的 CTAP |
| webauthn | 生成设备凭据，响应服务器挑战，验证设备证明和可选的生物特征。对应图 7.2 和图 7.5 |
| fido | 协调客户端、令牌、服务器，组合上述两个构件并提交状态 |

组合接口使用 fido.h，设备授权状态保存在 Device.authorization 中。

## 编译和验收

在交付目录执行 sh 验收.sh。也可以进入源码目录运行以下命令。

- make 生成 build/libfido.a。调用方还需要链接 Makefile 中的 LDLIBS。
- make test 运行 tests 下的 CPace 向量、PIN 授权、设备凭据和可选 LFW 测试。
- make benchmark 运行 tests/benchmark 下的完整三方流程，包括拒绝用例和每模式 1000 轮计时。输出 build/repeat.csv。
- make clean 移除 build 目录中的编译产物和复测结果。切换依赖或编译配置时先保存所需结果并清理。

macOS 下需要 Xcode Command Line Tools、Perl、CMake（实测 3.31.6）及系统框架 CommonCrypto、CoreFoundation。首次 make 会自动校验并编译 [third_party](third_party/README.md) 里的 liboqs、libsodium 和 OpenSSL，无需下载密码库。make deps 可单独构建依赖。make distclean 清理本地构建结果。

原始人脸数据不随仓库分发。未设置 DATA_DIR 时跳过 LFW 样本用例，make reproduce 使用 results/distances.csv，计时仍重新运行。若需完整重算，将 DATA_DIR 设为包含 expect_all_CASIA.txt 和 datasets_npy 的目录绝对路径。仍支持原有 DEPS 环境变量定位数据。

## 测试材料与实验复现

tests/vectors/cpace_b3.json 保存草案第 21 版附录 B.3 的公开向量。cpace_draft21.h 含测试使用的字段和无效编码。test_cpace.c 独立编译以访问内部运算，测试入口不会进入静态库。验证范围为发起方和响应方模式，未覆盖对称模式和真实硬件互操作。

在源码目录执行以下命令。协议、测试、特征统计和报告数据处理均使用 C11。Make 负责构建和调度。

~~~sh
make reproduce
make pdf
~~~

make reproduce 按顺序执行 test、benchmark、timing、可选的 bio 和 report。timing 为三组 Kyber 参数分别编译 C 程序。bio 使用 tests/benchmark/bio.c 统计五组距离。report 使用 tools/report.c 汇总 build 中的计时和距离数据，结合 tools/templates 模板生成两份性能报告的 TeX 文件。

如需从归档数据生成报告，改用 make archive，然后运行 make pdf。只有 PDF 排版需要 XeLaTeX。技术手册的 TeX 源文件保存在技术文档目录，可直接用 XeLaTeX 编译。

补测与报告输出位于 build。归档数据保持不变。实际部署还需可信注册通道、真实通道绑定、用户在场验证、受保护存储、PIN 尝试限速与状态恢复。
