# 三方组合认证协议

本项目用 C 实现 CTAP 与 WebAuthn 的三方组合认证流程。示例程序 `fido-demo` 的入口在 [app/main.c](源码/app/main.c)。在一个终端运行时，客户端启动认证器和服务器两个子进程。注册一次后，重启程序并指定原账户目录即可再次登录。单因子模式验证凭据，双因子模式还要比对盲化后的生物特征。两种模式的 PIN 都只用于本地授权。

[单因子技术文档](技术文档/新型三方组合认证协议源码与技术文档.pdf) · [双因子技术文档](技术文档/新型双因子三方组合认证协议源码与技术文档.pdf) · [单因子性能评估](性能评估/新型三方组合认证协议性能评估报告.pdf) · [双因子性能评估](性能评估/新型双因子三方组合认证协议性能评估报告.pdf)

[实验记录与复测方法](性能评估/README.md) · [结项报告核对记录](结项报告核对记录.md) · [交付说明](交付说明.md)

## 注册一次，重启后登录

在 macOS 或 Linux 上准备 C11 编译器、Make、CMake 3.20 或更高版本、OpenSSL 3 开发文件、`shasum`、`tar` 和 `ar`。OpenSSL 如安装在自定义目录，先把 `OPENSSL_ROOT_DIR` 设为含有 `include` 和 `lib` 的安装前缀。

首次编译时，libsodium 要求“源码”目录的绝对路径不含空格。从仓库根目录执行以下命令，编译程序并创建单因子账户。一个账户目录只保存一份凭据。已有账户可跳到登录步骤。

```sh
cd 源码
make
mkdir -m 700 demo-data
./build/fido-demo register single demo-data
```

注册成功后，服务器输出 `ML-KEM-1024 accepted=1`，客户端显示 `register OK`。服务器按 ML-KEM-1024、ML-KEM-768、ML-KEM-512 的顺序提供候选算法，示例认证器支持三项，因此选中第一项。已有凭据沿用注册时的参数。

程序在 `demo-data/` 下生成 `credentials/`。以下命令列出两端的记录文件和存储密钥文件。只运行 `make` 不会生成这些文件。

```sh
ls demo-data/credentials/
```

注册命令退出后，在“源码”目录下使用原账户目录 `demo-data` 登录。每条命令都会重新启动三个进程。

```sh
./build/fido-demo login single demo-data
./build/fido-demo login single demo-data
```

两次登录均应显示 `login OK`，认证器和服务器的计数从注册时的 0 依次增至 1 和 2。重开终端后，进入同一个“源码”目录即可再次执行登录命令。

示例默认使用 PIN `123456`，自动确认用户在场。备份时请保留整个 `credentials/` 子目录。存储密钥和加密记录在同一目录内，请只使用测试数据。

## 输入 PIN 和双因子样本

仍在“源码”目录下运行。为保留单因子账户，另建 `demo-feature/` 用于双因子注册。每次输入相同的测试 PIN。登录时，认证器提示 `press Enter to confirm` 后再按一次回车。

```sh
app=./build/fido-demo
F=examples/features
D=demo-feature
mkdir -m 700 "$D"
"$app" register dual "$D" --ask-pin --feature "$F/ref.bin"
FIDO_TOUCH=ask "$app" login dual "$D" --ask-pin --feature "$F/d150.bin"
```

`d150.bin` 与注册样本恰好相差 150 位，应当通过。要查看特征比对失败时的输出，保持 PIN 不变，执行

```sh
"$app" login dual "$D" --ask-pin --feature "$F/d151.bin"
```

这次相差 151 位，服务器输出 `accepted=0`，客户端以 1 退出。凭据已经验证成功，所以两端计数仍然递增。

- `--ask-pin` 每次调用单独生效。PIN 至少 4 个 Unicode 码点，UTF-8 编码后至多 63 字节。
- `--feature FILE` 仅用于双因子模式。文件是 64 字节原始二进制特征。以文件注册后，每次登录都要提供当次文件。

## 按任务查找手册和源码

| 要做的事 | 手册位置 | 代码入口 |
|---|---|---|
| 区分本地命令授权与站点验证 | 第 2.2 节图 2 | [ctap.c](源码/src/ctap.c)、[webauthn.c](源码/src/webauthn.c) |
| 找到三端入口、模块和依赖 | 第 2.3 节图 3 | [app/main.c](源码/app/main.c) |
| 查看密钥用途与凭据算法的协商顺序 | 第 3 章 | [凭据算法](源码/src/webauthn.c)、[依赖说明](源码/src/vendor/README.md) |
| 区分认证器初始化与首次设置 PIN | 第 4.1、8.1 节 | [provision.c](源码/src/provision.c) |
| 查看绑定时的密钥确认和核验命令时的用户在场确认 | 第 4 章图 4，第 8.2、8.4 节 | [tempo.c](源码/src/pake/tempo.c)、[ctap.c](源码/src/ctap.c) |
| 核对凭据验证和特征比对 | 第 5 章图 5，双因子特征比对和输入格式见第 5.3、8.6 节 | [webauthn.c](源码/src/webauthn.c)、[biometric.h](源码/include/biometric.h) |
| 接入三方接口 | 第 6 章图 6、第 8 章、第 9.4 节 | [client_round](源码/app/main.c)、[fido.h](源码/include/fido.h) |
| 核对计数、查找注册后生成的凭据文件 | 第 6.2、7.1 节 | [roles_io.h](源码/app/roles_io.h) |
| 查看等待应答时保留的数据，核对各帧字段 | 第 7.2、7.3 节，通信量见[附表](技术文档/协议通信量附表.md) | [fido.h](源码/include/fido.h)、[webauthn.c](源码/src/webauthn.c) |
| 分三个终端观察消息和回调 | 第 9.3 节，参数速查见附录 A | [app/main.c](源码/app/main.c) |
| 处理注册中断和登录报错 | 第 10.2、10.3 节 | [重复登录检查](源码/examples/relogin.sh) |

在 `源码/` 下运行 `make test` 可检查两种模式的重启后登录、特征比对阈值和错误 PIN。构建方式、验收结果及手册编译命令见[交付说明](交付说明.md)。
