# 三方组合认证协议 · TEMPO 研究版

认证库提供凭据注册和身份认证接口。注册时，认证器生成密钥对，服务器将公钥登记到站点账户。认证时，服务器核验验证符和计数器。双因子模式还会比对本次采集的样本和注册时的参考特征。

应用通过 `源码/include/fido.h` 调用分角色接口。客户端取得用户输入的 PIN，认证器确认用户在场并核验命令的认证标签。

## 技术文档与代码示例

`技术文档/` 目录下的《新型三方组合认证协议源码与技术文档》和《新型双因子三方组合认证协议源码与技术文档》分别介绍单因子和双因子模式，均提供 PDF 和 LaTeX 源文件。两册的主要章节对应如下。

| 开发任务 | 技术文档 | 源码目录下的参考文件 |
| --- | --- | --- |
| 接入步骤与模式选择 | 第 1.4 节、第 2 章 | `include/fido.h` |
| 选择凭据参数 | 第 3.2 节 | `Makefile`、`CMakeLists.txt` |
| 发行认证器，完成首次配置 | 第 4 章、第 8.2 至 8.3 节 | `examples/roles_app.c` |
| 查看注册与认证时序图 | 第 5.1、5.2 节，图 6、图 7 | `src/webauthn.c` |
| 按消息顺序调用接口，接入回调 | 第 6 章、第 8.4 至 8.5 节 | `src/roles.c`、`examples/roles_ipc.c` |
| 保存和恢复状态，处理注册中断 | 第 8.6 至 8.10 节 | `examples/roles_store.h` |
| 编码和比对特征 | 双因子册第 8.11 节 | `include/biometric.h` |
| 在三个终端运行各角色 | 第 9.3 节 | `examples/roles_ipc.c` |
| 三进程注册与重启认证示例 | 第 9.7 节 | `examples/roles_app.c`、`examples/run_roles_app.sh` |

## 开始使用

在交付根目录运行 `sh 验收.sh` 可执行整体验收。编译环境和测试范围见下文“构建与测试”。示例命令和源码相对路径均以 `源码/` 为起点。先编译两个示例。

```sh
make build/demo-roles_ipc build/demo-roles_app
```

### 在三个终端观察各角色的消息流

`examples/roles_ipc.c` 使用命名管道。三个终端应位于同一台机器，使用同一账户，均进入 `源码/` 目录。先在第一个终端创建本轮专用目录，记下打印的绝对路径。

```sh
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

依次检查 `setup OK`、`register OK` 和 `login OK`。三个进程退出后，本轮认证器和账户状态随之释放。测试双因子时另建目录，将三条命令末尾的 `single` 都换成 `dual`。

要模拟注册响应未送达，在新一轮中把 `client` 改为 `drop`。要模拟服务器已接受注册但结果丢失，另起一轮，只把 `server` 改为 `server-drop-result`。后一种情况下，客户端显示 `registration result unknown` 并以状态码 1 退出。命名管道示例默认等待 60 秒，可用环境变量 `FIDO_IPC_TIMEOUT` 指定 1 至 3600 秒，超时退出码为 124。

### 注册一次，重启后连续认证

`examples/roles_app.c` 由客户端启动认证器和服务器两个子进程，通过两对本地套接字通信。以下命令在同一终端运行，每次都重新启动三个进程。确认每条命令退出码为 0 后再继续。`register` 在新的私有目录中完成发行、首次配置和注册。两次 `login` 分别恢复已有状态并执行一次认证。

```sh
D=$(mktemp -d)
./build/demo-roles_app register single "$D"
./build/demo-roles_app login single "$D"
./build/demo-roles_app login single "$D"
```

| 操作 | 认证器计数 | 认证器状态版本 | 服务器计数 | 账户状态版本 | 结果 |
| --- | --- | --- | --- | --- | --- |
| 注册 | 0 | 2 | 0 | 1 | `register OK` |
| 第一次认证 | 1 | 3 | 1 | 2 | `login OK` |
| 第二次认证 | 2 | 4 | 2 | 3 | `login OK` |

正常运行时，认证器在首次配置后多保存一次状态，因此两端版本号相差 1。测试双因子时另建目录，三次调用均改用 `dual`。运行 `make test-restart` 会调用 `examples/run_roles_app.sh`，自动核对两种模式的计数、版本号和结果。

`examples/roles_store.h` 负责示例的文件读写。`profile` 记录模式和凭据参数，`device.fp` 保存发行时取得的指纹。认证器和服务器分别从系统随机源生成 `device.key` 和 `account.key`，各自把 8 字节大端版本号与加密状态写入同一个临时文件，同步后重命名为 `device.state` 或 `account.state`，再同步目录。

如果目录中留有 `pending`，先按第 8.7 和 8.10 节核对设备与账户记录。示例中的密钥、快照和版本号保存在同一目录，恢复旧目录时版本号也会回退。为识别旧快照，认证器和服务器应分别保管密钥，从独立的可信存储读取版本号并传给加载函数。

## 接入分角色接口

### 运行前准备

运行 `make build/libfido.a` 编译静态库，在应用源文件中包含 `fido.h`。手动链接命令和依赖顺序见两册第 9.5 节。每个进程在创建对象前调用一次 `fido_init()`，三端使用相同的凭据参数和服务器标识符 `rp`。

客户端和服务器从当前受保护连接取得相同的 32 字节令牌绑定状态 `tb`，分别传给 `client_respond()` 和 `server_start()`。管道示例采用固定测试值，重启示例在每次启动时生成随机值供两端模拟使用。

发行时，认证器调用 `device_issue()`，将输出的配置公钥指纹 `fp`（SHA-256 原始 32 字节）登记到独立可信的设备清单。客户端从清单读取 `fp`，首次配置时据此核对公钥，后续绑定仍传入这份指纹。客户端与认证器通过 TEMPO 建立的绑定状态 `bs` 只用于本轮本地授权。

### 无键盘认证器的首次配置

客户端取得用户输入的 PIN，调用 `setup_client_*` 接口核对公钥和确认值。认证器通过 `setup_device_*` 接口处理配置消息。认证器在 `setup_device_confirm()` 中调用 `Presence` 确认用户在场，随后客户端发送加密配置记录。服务器不参与首次配置。两端对已启动的操作各调用一次结束函数，中途取消也要结束。认证器完成写入后先保存状态，再发送回执。若客户端返回 `FIDO_UNCONFIRMED`，先核对认证器是否已经写入配置。

### 注册与认证

同一对象上的操作依次执行。注册时三端传入 `enroll=true`，认证时传入 `false`。

1. 认证器调用 `device_start()`，通过应用提供的 `Presence` 回调确认用户在场。客户端收到就绪通知后请求挑战。
2. 服务器为本次操作选择账户，调用 `server_start()` 生成挑战，保留操作句柄。
3. 客户端调用 `client_respond()`。两次同步 `DeviceCall` 回调分别传递绑定请求和命令消息。认证器用同一句柄依次调用 `device_step()` 处理。结束或中断时调用一次 `device_finish_ex()`。若已生成响应，须在保存最新状态后再发出。
4. `client_respond()` 返回 `FIDO_OK` 后，客户端提交完整响应。服务器调用 `server_finish()` 核验，接受后先保存账户状态，再返回成功回执。中途取消或超时时，服务器改用 `server_finish(op, NULL)` 结束会话。

传输 `FidoFrame` 时只发送 `data` 中前 `len` 个字节。接收端先检查长度不超过 8192 字节，再读入消息。管道示例在库消息外添加 1 字节类型和 2 字节大端长度，用于应用分发。应用可替换传输层，保留库生成的消息内容。

### 两种模式的输入

| 模式 | 独立账户初始化 | 注册特征 | 认证特征 |
| --- | --- | --- | --- |
| 单因子 | `server_new(rp, false, 0)` | `NULL, 0` | `NULL, 0` |
| 双因子 | `server_new(rp, true, 150)` | 64 字节参考特征 | 64 字节当前样本 |

双因子特征按同一规则量化。使用 `include/biometric.h` 打包时，先清零 64 字节缓冲区，再按编号 0 至 511 调用 `bio_set()`，每字节从最高位写起。示例要求 `bio_distance()` 计算的汉明距离不超过 150 位。两个示例都使用固定 PIN 和合成特征，在场回调自动确认。

### 状态更新与注册中断

认证器检查 `device_finish_ex(op, &changed)` 写入的 `changed`。授权尝试次数可能在操作失败时改变，也要保存。设备回调失败时，客户端收到 `FIDO_DENIED`，可由回调在 `ctx` 中记录超时、读写失败或设备拒绝等具体原因。

同一站点的多个账户使用 `site_new()` 和 `account_new()` 创建，分别以 `site_save()`、`account_save()` 保存站点和账户。多凭据设备由应用维护账户与位置的对应关系，在启动操作前调用 `device_select()` 选择位置。

若注册结果丢失，先保留设备记录。用 `device_slot_count()` 查询位置数，分别通过 `device_record_info()` 和 `server_record_info()` 核对对应账户的登记状态与凭据标识符。确认该凭据未被服务器采用且获准清理后，才可向 `device_clear_record()` 传入位置和当前凭据标识符。随后重新查询 `device_records_size()` 并保存新快照。认证中断时保留已更新的计数器。

## 凭据参数的选择

默认凭据参数为 ML-KEM-1024。Make 按编译器和编译、链接选项区分 `build/config/` 下的构建目录，每次请求的 `build/libfido.a` 或示例路径都会重新链接到对应产物。实际链接的凭据参数可用 `fido_credential_profile()` 或 `./build/demo-roles_ipc --profile` 查询。`make test-build` 依次切换 512、768、1024、512、768、1024、512，并核对注册和认证消息长度。

`make matrix` 在 512、768、1024 下依次执行七项测试和四个单进程示例，最后再按原构建参数运行一遍。首次配置和 TEMPO 绑定固定使用 ML-KEM-768。

可信启动程序可以在运行时按客户端、认证器和服务器共同允许的最高参数，构建并启动对应的三进程示例。以下命令选出 768。

```sh
python3 examples/profiles.py --server 512,768,1024 --client 768,1024 --device 512,768 --mode dual
python3 tests/test_profiles.py -v
```

同一命令中只允许指定一次 `--mode`。启动前程序会核对可执行文件返回的参数值。增加 `--select-only` 仅检查选择结果。`--registered 768` 模拟已登记参数约束，三端必须都允许该参数。无共同选项时启动程序停止。示例使用临时新账户，不恢复历史凭据。参数选择由本地应用完成，C 库仍按参数分别编译，协议消息中没有参数协商步骤。

## 性能评估与复测

报告统计使用 Python 3.8 及以上版本的标准库，PDF 排版另需 XeLaTeX、ctex 和 pgfplots。常规验收无须安装 Python 或排版工具。

| 实验 | 样本与范围 | 归档文件，均位于 `results/` |
|---|---|---|
| 组合流程与独立认证主实验 | 每种模式、每组参数各 6 批，每批预热 30 次后测 200 次。组合流程分开统计配置、注册和认证，独立认证使用已注册凭据 | `single/` 和 `dual/` 各有 `combined.csv`、`web.csv` |
| 三进程注册与认证 | 单、双因子各测三组参数，每组注册 1,200 次、认证 1,200 次，含模拟在场、本机调度、管道通信和结果返回 | `roles/timing.csv`、`roles/meta.json` |
| 默认参数三进程认证 | 两种模式各 1,200 次，随进程内主实验单独采集 | 两个模式目录中的 `ipc.csv` |
| 独立认证对照 | 6 组 KEM 与 8 组签名各预热 30 次、实测 1,000 次，按组列出认证器、客户端、服务器与总耗时。签名对照只比较计算时间 | `web512.csv`、`web768.csv`、`web1024.csv`、`signatures.csv` |
| 交替计时 | 各参数组下两种模式各 1,000 轮。默认验收记录另存 | `mlkem*.csv`、`raw.csv` |
| 特征与流程一致性 | 1,642 个同人样本逐一核对两路接口。另对 726,768 个异人配对做离线距离统计 | `features.csv`、`distances.csv` |

`make roles-timing` 从 `examples/roles_ipc.c` 单独编译三组计时程序，输出位于 `build/roles/`。每批注册先预热 30 次，再记录 200 次。每次注册使用三个新进程和新账户，配置完成后从客户端发送 `START` 起计时，收到服务器 `RESULT` 时停止。每批用最后一次注册的凭据预热 30 次认证，再记录 200 次认证。三组参数按六种次序轮换，单、双因子交替先后。双因子使用合成特征，无需外部数据。

`roles/timing.csv` 共 7,200 行数据，时间单位为纳秒。`register_ns` 和 `login_ns` 分别按批内序号排列，同一行的两次操作不构成配对。环境、起止时间、组别、系统一分钟平均负载和摘要见 `roles/meta.json`。用 `python3 -B tools/roles.py check` 可单独核对三进程归档。原始的 `single/ipc.csv` 和 `dual/ipc.csv` 各测一次默认参数的六批认证，单独列示，保留全部正式样本。

分批独立认证每批使用 200 份不同凭据，见模式目录中的 `web.csv`。`web1024.csv` 等逐次对照复用一份凭据认证 1,000 次。两组实验分别计算均值。双因子计时阈值为 150 位。主实验、独立对照和三进程认证的合成特征距离为 128 位。交替计时 `raw.csv` 和 `mlkem*.csv` 使用两份全零特征，距离为 0。特征实验使用已提取向量，未计入图像采集或特征提取。授权输入、抽样规则和分组统计见 `data/README.md`。

`meta.json` 记录分批实验的运行环境、顺序、消息和快照长度、源码及三份 CSV 的摘要。独立对照和交替计时文件与同名 `.meta` 配套保存。`(cd results && shasum -a 256 -c SHA256SUMS)` 可单独核对归档数据文件。

| 核对对象 | 在“源码”目录执行 | 核对依据 |
|---|---|---|
| 归档主实验、默认参数三进程认证、独立认证与签名计时 | `sh tools/check-meta.sh --archive-source` | 先检查交付清单，再返回测量清单摘要 |
| 三组参数的三进程注册与认证 | `sh tools/check-meta.sh --roles-source` | 三进程采集脚本、构建配置和相关实现。与 `roles/meta.json` 的 `source_sha256` 对照 |
| 当前源码的主实验 | `sh tools/check-meta.sh --source` | 与本机新采集的主实验记录对照 |

`tools/versions/measurement.sha256` 保存主实验测量时的清单，`tools/versions/delivery.sha256` 记录交付文件。两份清单的差异限于 Makefile、公开头文件、版本检查、报告生成和三进程示例。检查程序去除只在 `FIDO_BENCH_REGISTER` 下编译的计时代码后，会逐字节核对原三进程示例的摘要。普通示例的命令和输出保持不变。

归档重建会比较主实验和对照记录的操作系统、架构、CPU、内存、编译器、编译选项及计时器。测量环境通过 macOS 的 `system_profiler`、`plutil` 和 `sw_vers` 或 Linux 的 `/proc` 读取。脚本按配置比对记录，相同配置可对应多台主机。

交替计时要求各段为正整数纳秒。设备耗时不得超过绑定与响应之和，服务器耗时不得超过挑战与验证之和。以下命令在临时副本中核对参数选择、环境差异和计时异常处理，不改写 `results/`。

```sh
python3 -B -m unittest discover -s tests -p 'test_*.py' -v
```

| 操作 | 使用随附记录 | 在本机重新测量 |
|---|---|---|
| 单因子报告 | `make single-archive && make single-pdf` | `make single-reproduce` |
| 双因子报告 | `make dual-archive && make dual-pdf` | `make dual-reproduce` |
| 两份报告 | `make archive && make pdf` | `make reproduce && make pdf` |

重建无需原始特征。双因子完整复测需要获授权的五组数据与均值，可通过 `make DATA_DIR=/绝对路径 dual-reproduce` 指定。复测和重建均输出 `build/single-performance.tex`、`build/dual-performance.tex` 及对应 PDF，比较前请先另存。`results/` 不随复测改写。

分步复测先运行 `make test` 和 `make roles-timing`，两册共用三进程数据。随后单因子依次运行 `make single-timing`、`make webauthn`、`make signatures`、`make single-report`、`make single-pdf`。双因子依次运行 `make dual-timing`、`make benchmark`、`make timing`、`make signatures`、`make test-data verify-bio`、`make dual-report`、`make dual-pdf`。计时期间请依次执行命令，避免并行任务影响测量。

## 构建与测试

需要支持 POSIX 时钟的 C11 编译器、Make、CMake 3.20 或更高版本、POSIX shell 以及 `ar`、`tar`、`shasum`、`awk`、`cmp`、`mktemp`、`mkfifo` 等工具。重启示例使用 `fork()`、本地套接字和 `/dev/urandom`。首次构建会离线编译随附的两份源码归档。macOS 未设置 `SDKROOT` 时，构建脚本通过 `xcrun` 定位 SDK。已验证环境为 macOS 14.4.1 arm64、Apple Clang 15 和 CMake 4.4.5。

| Make 命令 | 检查内容 |
| --- | --- |
| `make test` | 七项功能测试 |
| `make test-build` | 连续切换凭据参数，核对消息长度 |
| `make test-ipc` | 两种模式的正常交互、注册响应未提交、回执丢失，以及超时清理和对端退出，共八项 |
| `make test-restart` | 两种模式分别注册一次，再重启认证两次，核对两端的计数器和快照版本 |

Make 和 CMake 共用 `build/vendor`，请依次构建。CTest 共十项，包括七项功能测试、注册恢复、三进程交互和重启认证。

```sh
cmake -S . -B build/cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build/cmake
ctest --test-dir build/cmake --output-on-failure
```

整体验收另核对 `results/SHA256SUMS` 中的 28 个归档文件，并检查 `build/repeat.csv` 的表头、每种模式各 1,000 条计时记录和文件摘要。若提供授权特征输入，还会复核两种调用方式的判定结果及五组距离直方图。在交付根目录可用 `DATA_DIR=/绝对路径 sh 验收.sh` 指定输入。没有输入时跳过两项数据复测，读取压缩输入另需 gzip。

移动工程后请在新目录重新构建。`make clean` 会删除整个 `build/`，含依赖和本次复测结果，请先另存需要的记录。

## 协议与依赖

[TEMPO 原文图 2](https://eprint.iacr.org/2025/1399) 给出协议结构，[FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) 给出 ML-KEM 参数。项目采用的消息编码、SHAKE256 映射、PIN 预处理和命令授权见两册技术文档第 3 至 6 章。依赖版本和构建说明见 `src/vendor/README.md`。

## 附录　本地模拟与测试工具

`provision()`、`transact()` 和 `transact_ex()` 供同一进程中的模拟、功能测试和计时使用，声明保留在 `include/fido.h` 末尾。`provision()` 调用首次配置的分步接口，后两个函数复用分角色注册与认证流程。`transact_ex()` 可通过末尾的 `FidoProgress *` 返回操作进度。若修改 `FidoProgress` 的字段，需同时重新编译调用程序和静态库。

| 标志 | 含义 |
| --- | --- |
| `device_committed` | 认证器已在内存中写入凭据或递增认证计数器 |
| `server_received` | 响应已送达服务器 |
| `server_accepted` | 服务器已接受响应 |
| `device_state_changed` | 设备状态有变化，包括授权尝试次数发生变化，操作失败时也要保存 |

`make demo` 和 `make dual` 分别运行 `examples/single.c` 和 `examples/dual.c`。`make restore` 运行 `examples/restore.c`，演示保存与恢复后再次认证。`make recover` 运行 `examples/recover.c`，演示注册中断、核对记录和重试。
