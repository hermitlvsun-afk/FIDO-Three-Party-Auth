# 三方组合认证协议

本项目用 C 实现了客户端、认证器和服务器之间的注册与认证流程。三方接口见 [`fido.h`](源码/include/fido.h)。

注册时，认证器生成密钥对，服务器将公钥登记到用户账户。认证时，服务器核验验证符和计数器。双因子模式下，服务器还会比对当前样本和注册时的参考特征。

[单因子技术文档](技术文档/新型三方组合认证协议源码与技术文档.pdf) · [双因子技术文档](技术文档/新型双因子三方组合认证协议源码与技术文档.pdf) · [性能评估报告](性能评估/) · [交付说明](交付说明.md)

## 运行示例

编译需要 C11 编译器、Make、CMake 3.20 及以上版本和 POSIX 环境，详见[构建与测试](#构建与测试)。首次构建会离线编译随附的依赖库。

两个示例都使用固定 PIN，自动确认用户在场。命令中的 `single` 表示单因子模式。测试双因子模式时，请另建空目录，将同一示例中的 `single` 全部换成 `dual`。双因子示例使用合成特征。

### 注册与重启认证

在仓库根目录执行以下命令。进入 `源码/` 后，除非另有说明，其余命令都在该目录下运行。

```sh
cd 源码
make build/demo-roles_app
D=$(mktemp -d)
./build/demo-roles_app register single "$D"
./build/demo-roles_app login single "$D"
./build/demo-roles_app login single "$D"
```

每次运行 [roles_app.c](源码/examples/roles_app.c) 编译出的程序，客户端都会启动认证器和服务器两个子进程，通过两对本地套接字通信。`register` 完成认证器发行、首次配置和注册，把状态保存在 `$D` 中。每次 `login` 都从该目录恢复状态，认证成功后两端的计数器各加 1。

| 操作 | 认证器计数 | 认证器状态版本 | 服务器计数 | 账户状态版本 | 结果 |
| --- | --- | --- | --- | --- | --- |
| 注册 | 0 | 2 | 0 | 1 | `register OK` |
| 第一次认证 | 1 | 3 | 1 | 2 | `login OK` |
| 第二次认证 | 2 | 4 | 2 | 3 | `login OK` |

认证器在首次配置后多保存了一次状态，因此表中的版本号比服务器高 1。运行 `make test-restart` 可自动核对两种模式的输出。

[roles_store.h](源码/examples/roles_store.h) 负责读写状态文件。`profile` 记录模式和凭据参数，`device.fp` 保存发行时的配置公钥指纹。认证器和服务器分别用系统随机源生成 `device.key` 和 `account.key`。保存时，各端把 8 字节大端版本号和加密状态写入同一个临时文件，同步后重命名为 `device.state` 或 `account.state`，再同步目录。

如果目录中留有 `pending`，先按技术文档第 8.7 和 8.10 节核对设备与账户记录。示例把密钥、快照和版本号放在同一目录，恢复旧目录会使版本号一同回退。实际接入时，两端应分别保管密钥，从独立的可信存储读取版本号并传给加载函数。

### 在三个终端查看消息收发

[roles_ipc.c](源码/examples/roles_ipc.c) 使用命名管道。在同一台机器上用同一账户打开三个终端，分别进入 `源码/` 目录。

在第一个终端编译示例、创建临时目录并启动服务器。记下 `echo` 打印的路径。

```sh
make build/demo-roles_ipc
D=$(mktemp -d)
echo "$D"
./build/demo-roles_ipc server "$D" single
```

看到 `server ready` 后，在第二个终端将 `D` 设为上一步打印的路径，启动认证器。

```sh
D='/替换为第一个终端打印的路径'
./build/demo-roles_ipc device "$D" single
```

看到 `device ready` 后，在第三个终端指定同一路径，启动客户端。

```sh
D='/替换为第一个终端打印的路径'
./build/demo-roles_ipc client "$D" single
```

客户端依次输出 `setup OK`、`register OK` 和 `login OK`。进程退出后，认证器和账户状态随之释放。

管道示例还可以模拟两种注册中断。每次测试都用新目录，重新启动三个进程。

- 将 `client` 换成 `drop`，客户端不提交注册响应，输出 `registration response not submitted`。
- 将 `server` 换成 `server-drop-result`，服务器接受注册但不返回结果。客户端输出 `registration result unknown`，退出码为 1。

默认超时为 60 秒。环境变量 `FIDO_IPC_TIMEOUT` 可设为 1 至 3600 秒，超时退出码为 124。

## 技术文档与源码

[技术文档](技术文档/) 目录包含两册文档的 PDF 和 LaTeX 源文件。

| 开发任务 | 技术文档 | 相关文件 |
| --- | --- | --- |
| 接入步骤与模式选择 | 第 1.4 节、第 2 章 | [`include/fido.h`](源码/include/fido.h) |
| 选择凭据参数 | 第 3.2 节 | [`Makefile`](源码/Makefile)、[`CMakeLists.txt`](源码/CMakeLists.txt) |
| 发行认证器，完成首次配置 | 第 4 章、第 8.2 至 8.3 节 | [`examples/roles_app.c`](源码/examples/roles_app.c) |
| 查看注册与认证时序图 | 第 5.1、5.2 节，图 6、图 7 | [`src/webauthn.c`](源码/src/webauthn.c) |
| 按消息顺序调用接口，接入回调 | 第 6 章、第 8.4 至 8.5 节 | [`src/roles.c`](源码/src/roles.c)、[`examples/roles_ipc.c`](源码/examples/roles_ipc.c) |
| 保存和恢复状态，处理注册中断 | 第 8.6 至 8.10 节 | [`examples/roles_store.h`](源码/examples/roles_store.h) |
| 编码和比对特征 | 双因子册第 8.11 节 | [`include/biometric.h`](源码/include/biometric.h) |
| 在三个终端运行各角色 | 第 9.3 节 | [`examples/roles_ipc.c`](源码/examples/roles_ipc.c) |
| 注册后重启认证 | 第 9.7 节 | [`examples/roles_app.c`](源码/examples/roles_app.c)、[`examples/run_roles_app.sh`](源码/examples/run_roles_app.sh) |

## 分角色接口

### 初始化

运行 `make build/libfido.a` 编译静态库，在应用源文件中包含 `fido.h`。手动链接命令和依赖顺序见两册第 9.5 节。每个进程在创建对象前调用一次 `fido_init()`，三端使用相同的凭据参数和服务器标识符 `rp`。

客户端和服务器从当前受保护连接取得相同的 32 字节令牌绑定状态 `tb`，分别传给 `client_respond()` 和 `server_start()`。管道示例采用固定测试值，重启示例在每次启动时生成随机值供两端模拟使用。

发行方调用 `device_issue()`，将配置公钥的 SHA-256 指纹 `fp`（32 字节）登记到独立的可信设备清单中。客户端从清单读取 `fp`，首次配置时用它核对公钥，后续绑定也使用同一指纹。客户端与认证器通过 TEMPO 建立的绑定状态 `bs` 只用于本轮本地授权。

### 无键盘认证器的首次配置

首次配置只涉及客户端和认证器。客户端通过 `setup_client_*` 接口处理用户输入的 PIN，核对公钥和确认值。认证器通过 `setup_device_*` 接口处理配置消息，在 `setup_device_confirm()` 中调用 `Presence` 确认用户在场。客户端随后发送加密配置记录，认证器写入并保存状态后再发送回执。

客户端和认证器分别调用 `setup_client_finish()` 和 `setup_device_finish()` 结束操作。每个已启动的操作都要调用一次对应的结束函数，包括中途取消的操作。若客户端返回 `FIDO_UNCONFIRMED`，先核对认证器是否已写入配置。

### 注册与认证

客户端接收用户输入的 PIN，认证器核验命令的认证标签。同一对象上的操作依次执行。注册时三端传入 `enroll=true`，认证时传入 `false`。

1. 认证器调用 `device_start()`，通过应用提供的 `Presence` 回调确认用户在场。客户端收到就绪通知后请求挑战。
2. 服务器为本次操作选择账户，调用 `server_start()` 生成挑战，保留操作句柄。
3. 客户端调用 `client_respond()`。两次同步 `DeviceCall` 回调分别传递绑定请求和命令消息。认证器用同一句柄依次调用 `device_step()` 处理。结束或中断时调用一次 `device_finish_ex()`。若已生成响应，须在保存最新状态后再发出。
4. `client_respond()` 返回 `FIDO_OK` 后，客户端提交完整响应。服务器调用 `server_finish()` 核验，接受后先保存账户状态，再返回成功回执。中途取消或超时时，服务器改用 `server_finish(op, NULL)` 结束会话。

传输 `FidoFrame` 时只发送 `data` 中前 `len` 个字节。接收端先检查长度不超过 8192 字节，再读入消息。管道示例在库消息外添加 1 字节类型和 2 字节大端长度，用于应用分发。应用可替换传输层，保留库生成的消息内容。

### 单因子和双因子的输入

| 模式 | 独立账户初始化 | 注册特征 | 认证特征 |
| --- | --- | --- | --- |
| 单因子 | `server_new(rp, false, 0)` | `NULL, 0` | `NULL, 0` |
| 双因子 | `server_new(rp, true, 150)` | 64 字节参考特征 | 64 字节当前样本 |

注册和认证使用相同的特征量化规则。使用 `include/biometric.h` 打包时，先清零 64 字节缓冲区，再按编号 0 至 511 调用 `bio_set()`，每字节从最高位写起。示例要求 `bio_distance()` 计算的汉明距离不超过 150 位。

### 状态更新与注册中断

调用 `device_finish_ex(op, &changed)` 后，只要 `changed` 为真就保存认证器状态。即使操作失败，授权尝试次数也可能已经改变。设备回调失败时，客户端收到 `FIDO_DENIED`，可由回调在 `ctx` 中记录超时、读写失败或设备拒绝等具体原因。

同一站点的多个账户使用 `site_new()` 和 `account_new()` 创建，分别以 `site_save()`、`account_save()` 保存站点和账户。如果认证器保存了多份凭据，应用需记录每个账户对应的凭据位置，并在操作开始前调用 `device_select()` 选择位置。

认证中断时，保留已更新的计数器。若注册结果丢失，先保留认证器上的凭据，按以下步骤核对。

1. 用 `device_slot_count()` 查询位置数，再用 `device_record_info()` 和 `server_record_info()` 核对两端的登记状态与凭据标识符。
2. 确认服务器未采用该凭据且已获准清理后，才可调用 `device_clear_record()`，传入位置和当前凭据标识符。
3. 重新查询 `device_records_size()`，保存新快照。

## 凭据参数

凭据默认使用 ML-KEM-1024。首次配置和 TEMPO 绑定固定使用 ML-KEM-768。调用 `fido_credential_profile()` 或运行 `./build/demo-roles_ipc --profile` 可以查看实际链接的凭据参数。

C 库按参数分别编译。Make 根据编译器、编译选项和链接选项在 `build/config/` 下区分构建目录，并为 `build/libfido.a` 和各示例程序更新符号链接。

[profiles.py](源码/examples/profiles.py) 默认选择三端共同允许的最高参数，核对可执行文件返回的参数值后启动三个进程。下面的例子中，三端唯一的共同选项是 ML-KEM-768。

```sh
python3 examples/profiles.py --server 512,768,1024 --client 768,1024 --device 512,768 --mode dual
python3 tests/test_profiles.py -v
```

参数由本地程序选定，协议消息中没有参数协商步骤。没有共同选项时，程序报错退出。

- `--select-only` 只显示选择结果，跳过编译和启动。
- `--registered 768` 要求三端都允许已登记的 ML-KEM-768。示例仍使用临时账户，不会恢复历史凭据。
- `--mode` 只能指定一次，默认值为 `single`。

## 性能评估与复测

[单因子报告](性能评估/新型三方组合认证协议性能评估报告.pdf)和[双因子报告](性能评估/新型双因子三方组合认证协议性能评估报告.pdf)的第 3 章给出三进程时延，第 4 章列出进程内各步骤耗时，第 5 章比较独立认证的计算时间。

### 实验数据

下表中的文件均位于 [`results/`](源码/results/)。

| 实验 | 样本与范围 | 数据文件 |
|---|---|---|
| 进程内组合流程与独立认证 | 每种模式、每组参数各 6 批，每批预热 30 次后测 200 次。组合流程分开统计配置、注册和认证，独立认证使用已注册凭据 | `single/` 和 `dual/` 各有 `combined.csv`、`web.csv` |
| 三进程注册与认证 | 单、双因子各测三组参数，每组注册 1,200 次、认证 1,200 次，含模拟在场、本机调度、管道通信和结果返回 | `roles/timing.csv`、`roles/meta.json` |
| 默认参数三进程认证 | 两种模式各 1,200 次，与进程内主实验同期采集 | `single/ipc.csv`、`dual/ipc.csv` |
| 独立认证对照 | 6 组 KEM 与 8 组签名各预热 30 次、实测 1,000 次，按组列出认证器、客户端、服务器与总耗时。签名对照只比较计算时间 | `web512.csv`、`web768.csv`、`web1024.csv`、`signatures.csv` |
| 交替计时 | 每组参数下，单因子和双因子各测 1,000 轮 | `mlkem*.csv`、`raw.csv` |
| 特征与流程一致性 | 1,642 个同人样本逐一核对两路接口。另对 726,768 个异人配对做离线距离统计 | `features.csv`、`distances.csv` |

### 计时方法

`make roles-timing` 从 `examples/roles_ipc.c` 单独编译三组计时程序，输出位于 `build/roles/`。每批注册先预热 30 次，再记录 200 次。每次注册使用三个新进程和新账户，配置完成后从客户端发送 `START` 起计时，收到服务器 `RESULT` 时停止。认证阶段复用该批最后一次注册的凭据，预热 30 次，再测 200 次。三组参数按六种次序轮换，单因子和双因子轮流先测。双因子使用合成特征，无需外部数据。

`roles/timing.csv` 共 7,200 行数据，时间单位为纳秒。`register_ns` 和 `login_ns` 分别按批内序号排列，同一行的两次操作不构成配对。环境、起止时间、组别、系统一分钟平均负载和摘要见 `roles/meta.json`。用 `python3 -B tools/roles.py check` 可单独核对三进程归档。默认参数的首测结果另存于 `single/ipc.csv` 和 `dual/ipc.csv`，每种模式各六批。

独立认证有两组计时结果。`single/web.csv` 和 `dual/web.csv` 每批使用 200 份不同的凭据，`web512.csv`、`web768.csv` 和 `web1024.csv` 则复用同一份凭据认证 1,000 次。两组实验分别计算均值。

双因子计时的汉明距离阈值为 150 位。主实验、独立对照和三进程认证的合成特征距离为 128 位。交替计时 `raw.csv` 和 `mlkem*.csv` 使用两份全零特征，距离为 0。特征实验使用已提取向量，未计入图像采集或特征提取。数据授权要求、抽样规则和分组统计见[特征数据说明](源码/data/README.md)。

### 校验归档与源码版本

`meta.json` 记录分批实验的运行环境、顺序、消息和快照长度、源码及三份 CSV 的摘要。独立对照和交替计时文件与同名 `.meta` 配套保存。`(cd results && shasum -a 256 -c SHA256SUMS)` 可单独核对归档数据文件。

| 核对对象 | 命令 | 核对依据 |
|---|---|---|
| 归档主实验、默认参数三进程认证、独立认证与签名计时 | `sh tools/check-meta.sh --archive-source` | 先检查交付清单，再返回测量清单摘要 |
| 三组参数的三进程注册与认证 | `sh tools/check-meta.sh --roles-source` | 三进程采集脚本、构建配置和相关实现。与 `roles/meta.json` 的 `source_sha256` 对照 |
| 当前源码的主实验 | `sh tools/check-meta.sh --source` | 与本机新采集的主实验记录对照 |

`tools/versions/measurement.sha256` 保存主实验测量时的清单，`tools/versions/delivery.sha256` 记录交付文件。两份清单的差异限于 Makefile、公开头文件、版本检查、报告生成和三进程示例。检查程序去除只在 `FIDO_BENCH_REGISTER` 下编译的计时代码后，会逐字节核对原三进程示例的摘要。

重建报告时，脚本会比较主实验和对照记录的操作系统、架构、CPU、内存、编译器、编译选项及计时器。测量环境通过 macOS 的 `system_profiler`、`plutil` 和 `sw_vers` 或 Linux 的 `/proc` 读取。多台主机可能具有相同的配置。

交替计时的各段耗时以纳秒为单位，必须为正整数。设备耗时不得超过绑定与响应之和，服务器耗时不得超过挑战与验证之和。以下命令在临时副本中核对参数选择、环境差异和计时异常处理，不改写 `results/`。

```sh
python3 -B -m unittest discover -s tests -p 'test_*.py' -v
```

### 重建报告与重新测量

生成报告需要 Python 3.8 及以上版本的标准库，编译 PDF 还需要 XeLaTeX、ctex 和 pgfplots。常规验收无需安装这些工具。

| 报告 | 使用归档数据 | 在本机重新测量 |
|---|---|---|
| 单因子报告 | `make single-archive && make single-pdf` | `make single-reproduce` |
| 双因子报告 | `make dual-archive && make dual-pdf` | `make dual-reproduce` |
| 两份报告 | `make archive && make pdf` | `make reproduce && make pdf` |

用归档数据重建报告无需原始特征。完整复测双因子模式需要获授权的五组特征数据和均值文件，可用 `make DATA_DIR=/绝对路径 dual-reproduce` 指定目录。

两种方式都将报告写入 `build/`，文件名为 `single-performance` 或 `dual-performance`，扩展名为 `.tex` 和 `.pdf`。如需对照两次结果，请先另存上一份报告。`results/` 中的归档文件不会改写。

分步复测时，先运行 `make test` 和 `make roles-timing`。两份报告共用三进程数据。其余步骤见 [Makefile](源码/Makefile) 中的 `single-reproduce` 和 `dual-reproduce`。计时任务应串行执行，以免互相干扰。

## 构建与测试

需要支持 POSIX 时钟的 C11 编译器、Make、CMake 3.20 或更高版本、POSIX shell 以及 `ar`、`tar`、`shasum`、`awk`、`cmp`、`mktemp`、`mkfifo` 等工具。重启示例使用 `fork()`、本地套接字和 `/dev/urandom`。macOS 未设置 `SDKROOT` 时，构建脚本通过 `xcrun` 定位 SDK。已验证环境为 macOS 14.4.1 arm64、Apple Clang 15 和 CMake 4.4.5。

在仓库根目录运行 `sh 验收.sh` 可完成整体验收。也可以进入 `源码/` 目录单独运行以下测试。

| Make 命令 | 检查内容 |
| --- | --- |
| `make test` | 七项功能测试 |
| `make test-build` | 反复切换 ML-KEM-512、768 和 1024，核对注册和认证消息长度 |
| `make test-ipc` | 两种模式的正常交互、注册响应未提交、回执丢失，以及超时清理和对端退出，共八项 |
| `make test-restart` | 两种模式分别注册一次，再重启认证两次，核对两端的计数器和快照版本 |

`make matrix` 依次用三组凭据参数运行七项功能测试和四个单进程示例，最后用原构建参数再运行一次。

Make 和 CMake 共用 `build/vendor`，请依次构建。CTest 共十项，包括七项功能测试、注册恢复、三进程交互和重启认证。

```sh
cmake -S . -B build/cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build/cmake
ctest --test-dir build/cmake --output-on-failure
```

整体验收另核对 `results/SHA256SUMS` 中的 28 个归档文件，并检查 `build/repeat.csv` 的表头、每种模式各 1,000 条计时记录和文件摘要。若提供授权特征输入，还会复核两种调用方式的判定结果及五组距离直方图。在仓库根目录可用 `DATA_DIR=/绝对路径 sh 验收.sh` 指定输入。没有输入时跳过两项数据复测，读取压缩输入另需 gzip。

移动工程后请在新目录重新构建。`make clean` 会删除整个 `build/`，含依赖和本次复测结果，请先另存需要的记录。

## 协议与依赖

[TEMPO 原文图 2](https://eprint.iacr.org/2025/1399) 给出协议结构，[FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) 给出 ML-KEM 参数。项目采用的消息编码、SHAKE256 映射、PIN 预处理和命令授权见两册技术文档第 3 至 6 章。依赖版本和构建方法见[离线依赖说明](源码/src/vendor/README.md)。

## 单进程模拟与测试

`provision()`、`transact()` 和 `transact_ex()` 供同一进程中的模拟、功能测试和计时使用，声明见 `include/fido.h` 末尾。`provision()` 调用首次配置的分步接口，后两个函数复用分角色注册与认证流程。`transact_ex()` 可通过末尾的 `FidoProgress *` 返回操作进度。若修改 `FidoProgress` 的字段，需同时重新编译调用程序和静态库。

| 标志 | 含义 |
| --- | --- |
| `device_committed` | 认证器已在内存中写入凭据或递增认证计数器 |
| `server_received` | 响应已送达服务器 |
| `server_accepted` | 服务器已接受响应 |
| `device_state_changed` | 设备状态已改变，可能只更新了授权尝试次数。即使操作失败也要保存 |

`make demo` 和 `make dual` 分别运行 `examples/single.c` 和 `examples/dual.c`。`make restore` 运行 `examples/restore.c`，演示保存与恢复后再次认证。`make recover` 运行 `examples/recover.c`，演示注册中断、核对记录和重试。
