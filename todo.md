# BiglyBT 去中心化协议逆向工程、BEP 规范与多语言互操作 SDK 实施计划

## 目标概述
完全脱离 BiglyBT 客户端，通过源码逆向彻底理清 BiglyBT 去中心化分布式数据库（DDB / AzDHT）及其上层生态（社区聊天室 `azmsgsync`、种子评级 `azrating`、种子标签交换/共享、种子评论区）的底层协议与具体实现；输出原理文档（Markdown）与可移植的协议规范（BEP `.rst` 格式）；随后实现 **Java、Golang、Rust、C++** 四种语言的完整全功能互操作 SDK，并验证跨语言互联及与真实 BiglyBT 现网的互通。

---

## 阶段划分与任务清单

### Phase 0: 环境准备与仓库预克隆
- [x] 克隆 6 个 BiglyBT 仓库到 `repos/`
- [x] 安装并验证 Java 17、Golang 1.19、Rust 1.63、C++17（CMake + OpenSSL 3.0 + zlib）工具链
- [x] 检查沙盒网络环境（DNS 正常解析 `dht.biglybt.com -> 34.203.76.220`，但沙盒防火墙拦截公网出站 UDP）

### Phase 1: 深度源码逆向调查（3 路并行）
- [x] **Track A (DDB / AzDHT 核心协议调查)** -> `docs/_notes_ddb.md`
- [x] **Track B (社区聊天室 `azmsgsync` + `BuddyPluginBeta` 调查)** -> `docs/_notes_msgsync.md`
- [x] **Track C (种子评级 `azrating`、标签交换 `RelatedContentManager`、评论区调查)** -> `docs/_notes_ratings_tags_comments.md`

### Phase 2: 原理文档（Markdown）与 BEP 规范（`.rst`）编写（3 路并行）
- [x] `docs/01_ddb_architecture.md`
- [x] `docs/02_chat_msgsync_architecture.md`
- [x] `docs/03_ratings_tags_comments_architecture.md`
- [x] `beps/bep_biglybt_ddb.rst`
- [x] `beps/bep_biglybt_msgsync.rst`
- [x] `beps/bep_biglybt_ratings_comments.rst`
- [x] `beps/bep_biglybt_tag_exchange.rst`

### Phase 3: 四语言全功能独立 SDK 实现（4 路并行）
- [x] **SDK-Java** (`sdks/java/`)：纯 JDK 17 零外部依赖，`build/biglybt-sdk.jar`，8/8 自测套件全部通过
- [x] **SDK-Go** (`sdks/go/`)：纯 Go 1.19 标准库零外部依赖，`bin/biglybt-sdk`，`go test ./...` 与 `selftest` 全部通过
- [x] **SDK-Rust** (`sdks/rust/`)：纯 Rust 1.63 `std` 零外部 Crate（+ `libz` FFI），`target/release/biglybt-sdk`，`cargo test` 与 `selftest` 全部通过
- [x] **SDK-C++** (`sdks/cpp/`)：C++17 + CMake + OpenSSL 3.0 + zlib，`build/biglybt-sdk`，33/33 自测全部通过

### Phase 4: 跨语言互联测试与 BiglyBT 现网连通性验证
- [x] 初轮四语言本地 UDP 互联测试与缺陷定位（`tests/interop_local_results.md`）
- [x] 修复 Go SDK（3 处）与 Rust SDK（2 处）跨语言边界缺陷并验证通过
- [x] 真实 BiglyBT 现网连通性探测（`tests/live_network_results.md`，确认沙盒出站 UDP 被拦截，需在开放 UDP 的主机运行现网验证）
- [/] 最终全量四语言互联矩阵复测（`tests/run_final_interop.sh`）
