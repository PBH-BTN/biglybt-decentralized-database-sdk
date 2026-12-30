# BiglyBT 去中心化分布式数据库 (DDB / AzDHT) 架构与实现详解

本文档基于 BiglyBT 源码仓库（`/working_dir/c_3b74ca0de1abf4c0/repos/BiglyBT`）的逆向分析，完整描述 BiglyBT 去中心化分布式数据库（Decentralized Distributed Database，简称 **DDB**，底层网络常称为 **AzDHT**）的分层架构、引导与网络隔离、Kademlia 路由与 Vivaldi 坐标、节点 ID 生成与防伪造机制、存储与分散化（Diversification）模型、大数据分片传输层（`DHTUDPPacketData`）以及与周边插件（`mlDHT`、`azutp`、`aznettorbrowser`）的架构边界。

> **字节序约定**：AzDHT 线上协议中所有多字节整数与 IEEE-754 浮点数均采用**大端序（Big-endian / network byte order）**，对应 Java 的 `DataOutputStream` / `DataInputStream`。

---

## 1. 整体分层架构

BiglyBT DDB / AzDHT 采用清晰的六层堆栈设计，底层通过 **PRUDP**（Packet-based Reliable/Unreliable UDP）复用 BitTorrent UDP Tracker 端口，向上依次封装传输层、路由与控制层、本地数据库存储层、插件适配层和分布式数据库抽象层。

```text
+-----------------------------------------------------------------------+
|  上层应用 / 插件 (例如 BiglyBT-plugin-azmsgsync, DHTTrackerPlugin)      |
+-----------------------------------------------------------------------+
|  DDBase (DistributedDatabase API / DDBaseImpl / DDBaseHelpers)        |
|  - 键/值编码 (byte[], UTF-8 String, Java ObjectOutputStream)           |
|  - Transfer Handler 注册与跨版本类名迁移 (xfer_migration)               |
+-----------------------------------------------------------------------+
|  DHTPlugin (DHTPluginImpl / DHTPluginStorageManager)                  |
|  - 引导节点连接管理 (SEED_PORT=6881)                                    |
|  - Diversification 策略调度 (DT_NONE / DT_FREQUENCY / DT_SIZE)         |
+-----------------------------------------------------------------------+
|  DHTDB (DHTDBImpl / DHTDBMapping)                                     |
|  - 本地键值存储、TTL/过期清理、总量配额 (4 MiB)                          |
|  - Key Block 校验与缓存副本管理                                         |
+-----------------------------------------------------------------------+
|  DHTRouter / DHTControl (DHTControlImpl)                              |
|  - Kademlia k-bucket 路由表 (k=20, b=4, α=5)                           |
|  - Node ID 校验、Anti-Spoofing (random_id / MD5)                       |
|  - 并发 Lookup / Store / Republish / Vivaldi 坐标维护                  |
+-----------------------------------------------------------------------+
|  DHTTransportUDP (DHTTransportUDPImpl / DHTUDPUtils)                  |
|  - 8 类 RPC 报文编解码 (Action 1024..1039)                              |
|  - DHTUDPPacketData 大数据分片传输 (ACT_DATA=1035)                      |
|  - 备选网络联系人交换 (AltContacts) 与上传/国家统计拖尾 (v55)             |
+-----------------------------------------------------------------------+
|  PRUDP (PRUDPPacket / PRUDPPacketRequest / PRUDPPacketReply)          |
|  - UDP 报文收发 (MAX_PACKET_SIZE=8192, 实际限制 PACKET_MAX_BYTES=1400)  |
|  - connection_id MSB=1 与 Action>=1024，避免与 UDP Tracker 冲突         |
+-----------------------------------------------------------------------+
```

### 各层核心职责

| 层级 | 核心类 | 主要职责 |
|---|---|---|
| **PRUDP 传输基础层** | `PRUDPPacket`, `PRUDPPacketRequest`, `PRUDPPacketReply` | 定义 UDP 超时（`DEFAULT_UDP_TIMEOUT = 30000` ms）、最大包长（`MAX_PACKET_SIZE = 8192`）、`connection_id`、`action`、`transaction_id` 公共头部，并与 UDP Tracker 共享同一 UDP 端口。 |
| **DHT UDP 传输层** | `DHTTransportUDP`, `DHTTransportUDPImpl`, `DHTUDPPacketHelper`, `DHTUDPUtils`, `DHTUDPPacketData` | 实现 AzDHT 协议报文序列化/反序列化（`PACKET_MAX_BYTES = 1400`）、协议版本协商、时差（`clock_skew`）补偿、Vivaldi 坐标与 `AltContacts` 编解码、以及基于 `ACT_DATA = 1035` 的分片读写通道。 |
| **路由与控制层** | `DHTRouter`, `DHTControl`, `DHTControlImpl` | 维护 Kademlia 路由表、执行 `FIND_NODE` / `FIND_VALUE` / `STORE` / `QUERY_STORE` / `KEY_BLOCK` 控制流程、生成与验证 Anti-Spoofing `random_id`、计算节点 ID 与全网规模估算（`estimated_dht_size`）。 |
| **本地数据库层** | `DHTDB`, `DHTDBImpl`, `DHTDBMapping` | 管理本机托管的原始值与缓存值（单值最大 512 字节、总配额 4 MiB、最长存活 72 小时）、处理过期清理、维护 Key Block 状态与复制控制（`replication_control`）。 |
| **DHT 插件管理层** | `DHTPluginImpl`, `DHTPluginStorageManager` | 负责读取配置、绑定引导主机与端口、驱动周期性维护任务、管理本地 Diversification（分散化）触发阈值及分片读写逻辑。 |
| **DDB 抽象层** | `DDBaseImpl`, `DDBaseHelpers` | 向核心及第三方插件暴露统一的 `DistributedDatabase` 接口，负责应用层对象键编码、SHA-1 键摘要、以及 `Transfer` 类型键的 BiglyBT→Azureus 类名兼容映射。 |

---

## 2. 引导（Bootstrap）、网络隔离与协议版本

### 2.1 引导节点与默认端口

来源：`Constants.java`（57–59 行）、`DHTPluginImpl.java`（69–71 行）。

| 常量 | 值 | 说明 |
|---|---|---|
| `Constants.DHT_SEED_ADDRESS_V4` | `"dht.biglybt.com"` | IPv4 默认引导域名 |
| `Constants.DHT_SEED_ADDRESS_V6` | `"dht6.biglybt.com"` | IPv6 默认引导域名 |
| `Constants.DHT_SEED_ADDRESS_V6_TUNNEL` | `"dht6tunnel.biglybt.com"` | IPv6 隧道默认引导域名 |
| `DHTPluginImpl.SEED_PORT` | `6881` (UDP) | 默认引导 UDP 端口 |

公网引导时可以直接向种子发送 `FIND_NODE`。实测 `dht.biglybt.com:6881` 对 `PING` 超时，仍会返回联系人。可向返回的普通节点发送 `PING`，遇到 `ET_ORIGINATOR_ADDRESS_WRONG` 时，用回复中的地址更新后续请求通告的公网端点。UDP 套接字保持原绑定。

Java 示例客户端分别用网络 4（IPv4）和网络 3（IPv6）引导公共聊天，两路使用各自的 UDP 套接字、路由表、地址修正和重试计时器。共享的频道身份和历史记录位于消息层。节点推荐和多个 DHT 查询结果可合并为候选地址池。DHT 联系人、候选地址、近期成功响应的地址和消息作者属于不同统计口径，不能直接比较。

### 2.2 网络隔离（Network IDs）

AzDHT 在请求与响应头部携带 4 字节 `network` 字段（`protocol_version >= 9`），在协议层将不同网络彻底隔离：

| 常量 | 值 (`int32`) | 说明 |
|---|---|---|
| `DHT.NW_MAIN` | `0` | `NW_AZ_MAIN` 的已弃用别名 |
| `DHT.NW_AZ_MAIN` | `0` | Azureus/Vuze 传统 IPv4 主网 |
| `DHT.NW_AZ_CVS` | `1` | Azureus/Vuze CVS/测试 IPv4 网络 |
| *(保留空缺)* | `2` | 编号空缺，未使用 |
| `DHT.NW_AZ_MAIN_V6` | `3` | Azureus/Vuze IPv6 主网 |
| `DHT.NW_BIGLYBT_MAIN` | `4` | BiglyBT 主网（启用 `PROTOCOL_VERSION_BBT_UPLOAD_STATS = 55`） |

### 2.3 备选网络标识（`DHTTransportAlternativeNetwork`）

AzDHT 通过 `PING` 报文交换其他 Overlay / DHT 网络的联系人（`protocol_version >= 52`），支持以下网络类型 ID：

| 常量 | 值 (`uint8`) | 说明 |
|---|---|---|
| `AT_MLDHT_IPV4` | `1` | Mainline DHT (IPv4) |
| `AT_MLDHT_IPV6` | `2` | Mainline DHT (IPv6) |
| `AT_I2P` | `3` | I2P 网络 |
| `AT_BIGLYBT_IPV4` | `4` | BiglyBT IPv4 |
| `AT_BIGLYBT_IPV6` | `5` | BiglyBT IPv6 |
| `AT_TOR` | `6` | Tor 网络 |

预定义分组：`AT_ALL_PUB = { 1, 2, 3, 6 }`，`AT_ALL_I2P = { 4, 5 }`。

### 2.4 协议版本与厂商标识（Vendor IDs）

当前活跃协议版本与最低兼容版本（除非被配置项 `DHT.protocol.version.min` 覆盖）：

- `PROTOCOL_VERSION_AZ_MAIN = 54`
- `PROTOCOL_VERSION_AZ_CVS = 54`
- `PROTOCOL_VERSION_BIGLYBT = 55`（在 `NW_BIGLYBT_MAIN` 上新增可选的上传/国家统计拖尾字段）
- `PROTOCOL_VERSION_MIN_AZ = 51`、`PROTOCOL_VERSION_MIN_AZ_CVS = 51`、`PROTOCOL_VERSION_MIN_BIGLYBT = 51`
- `PRUDPPacket.getMinimumProtocolVersion(int network)` 默认对所有网络返回 `51`。

关键历史版本里程碑：`6`（Diversification 与 Continuation）、`7`（Anti-Spoof `random_id`）、`9`（`network` 与 `originator_version`）、`10`（Vivaldi 坐标）、`11`（`value.version` 取代 distance）、`12`（`node_status`）、`13`（`estimated_dht_size`）、`14`（`vendor_id` 与 Key Block 统计）、`15`（Vivaldi 通用标签列表与 `stats_type`）、`16`（`FIND_VALUE` 携带 Vivaldi）、`20`（扩展 `STATS` 计数）、`22`（`FIND_NODE` 请求携带 `node_status` 与规模估算）、`23`（`life_hours`）、`24`（`replication_control` 与 `ACT_DATA` 键长扩至 255）、`32`/`33`/`50`（递增严格的 Node ID 端口/IPv4 约束）、`51`（头部 `flags` 与可选 Vivaldi）、`52`（`AltContacts`）、`53`（头部 `flags2`）、`54`（响应头 `processing_time`）、`55`（BiglyBT 上传统计拖尾）。

厂商 ID（1 字节）：`VENDOR_ID_AELITIS = 0x00`（默认）、`VENDOR_ID_ShareNET = 0x01`、`VENDOR_ID_NONE = 0xff`。

---

## 3. PRUDP 帧结构与核心头部设计要点

AzDHT 将 Action ID 起始值设为 `1024`（范围 `1024..1039`），并将 `connection_id` 的最高有效位（MSB，`0x8000000000000000L`）强制置 `1`，从而能在同一 UDP 端口上无歧义地与 BitTorrent UDP Tracker 报文共存。

### 3.1 请求头与响应头的顺序差异

- **请求头（v≥53，实际长度 IPv4 = 44 字节 / IPv6 = 56 字节）**：`connection_id`（8）-> `action`（4）-> `transaction_id`（4）-> `protocol_version`（1）-> `vendor_id`（1）-> `network`（4）-> `originator_version`（1）-> `originator_address`（7/19）-> `originator_instance_id`（4）-> `originator_time`（8）-> `flags`（1）-> `flags2`（1）。
- **响应头（v≥54，实际长度 = 30 字节）**：`action`（4）-> `transaction_id`（4）-> `connection_id`（8）-> `protocol_version`（1）-> `vendor_id`（1）-> `network`（4）-> `target_instance_id`（4）-> `flags`（1）-> `flags2`（1）-> `processing_time`（2）。

注意：在响应头中，`action` 与 `transaction_id` 位于 `connection_id` **之前**，与请求头相反。

### 3.2 `flags` 与 `flags2` 语义（已验证 `VersionCheckClient.getDHTFlags()`）

- `flags`（v≥51，1 字节）：定义在 `DHTTransport.java`（35–36 行），`GF_NONE = 0x00`，`GF_DHT_SLEEPING = 0x01`。
- `flags2`（v≥53，1 字节）：来源已通过源码验证——`DHTTransportUDPImpl` 第 114、568 行调用 `VersionCheckClient.getSingleton().getDHTFlags()`（`VersionCheckClient.java` 749–765 行）。该方法从最近一次版本检查服务端返回的 bencoded 字典中读取 `"dht_flags"` 字段（ASCII 十进制整数字符串）并转为 `byte`；若无有效版本检查数据或不含 `"dht_flags"`，则返回默认值 **`(byte)0xff`**。BiglyBT 客户端源码中**未硬编码任何 `flags2` 位定义**，该字节作为服务端下发的不透明标志位在报头中透传。

### 3.3 源码中的实现怪癖（Interoperability Quirks）

1. **`DHT_HEADER_SIZE` 常量低估**：`DHTUDPPacketRequest.DHT_HEADER_SIZE = 43`（漏计 1 字节 `vendor_id`），实际 IPv4 头部为 **44 字节**（IPv6 为 **56 字节**）；`DHTUDPPacketReply.DHT_HEADER_SIZE = 26`（漏计 `vendor_id` 1 字节且将 4 字节 `network` 误算为 1 字节），实际响应头为 **30 字节**。
2. **`ACT_REPLY_STATS` 小于 `ACT_REQUEST_STATS`**：`ACT_REPLY_STATS = 1033`，而 `ACT_REQUEST_STATS = 1034`，与其他所有请求/响应对（偶数请求、奇数响应）顺序相反。
3. **`QueryStorage` 位图长度运算符优先级 Bug**：`DHTUDPPacketReplyQueryStorage.java`（75、125 行）编写了 `new byte[size + 7/8]`。由于 Java 中 `/` 优先级高于 `+`，`7/8` 恒为 `0`，因此线上实际位图长度为 **`size` 字节**（仅前 `ceil(size/8)` 字节存放 MSB-first 存在位，其余字节补零），而非预期的 `(size + 7) / 8` 字节。第三方实现**必须**复现此 Bug 才能与 BiglyBT 互通。

---

## 4. Kademlia 路由与 Vivaldi 网络坐标

### 4.1 Kademlia 默认参数

来源：`DHTControl.java`（42–52 行）。

| 常量 | 默认值 | 含义 |
|---|---|---|
| `K_DEFAULT` | `20` | 每个 k-bucket 的联系人上限 |
| `B_DEFAULT` | `4` | 路由表节点分裂因子 |
| `MAX_REP_PER_NODE_DEFAULT` | `5` | 每个 bucket 的替换缓存容量 |
| `SEARCH_CONCURRENCY_DEFAULT` | `5` | 并发搜索 RPC 数（α） |
| `LOOKUP_CONCURRENCY_DEFAULT` | `10` | 并发 Lookup RPC 数 |
| `CACHE_AT_CLOSEST_N_DEFAULT` | `1` | 缓存时选取的最近 N 个节点 |
| `ORIGINAL_REPUBLISH_INTERVAL_DEFAULT` | `8 * 60 * 60 * 1000` (8h) | 原始发布者重发布间隔 |
| `ORIGINAL_REPUBLISH_OFFSET_DEFAULT` | `0` | 重发布偏移时间 |
| `CACHE_REPUBLISH_INTERVAL_DEFAULT` | `30 * 60 * 1000` (30m) | 缓存节点重发布间隔 |
| `ENCODE_KEYS_DEFAULT` | `1` | Lookup/Store 前是否对 key 做 SHA-1 摘要 |
| `ENABLE_RANDOM_DEFAULT` | `1` | 是否启用随机 bucket 刷新查找 |

### 4.2 Vivaldi 网络坐标

AzDHT 通过 Vivaldi 虚拟坐标系统估计节点间的 RTT 延迟，以优化邻近节点选择：
- `protocol_version >= 10`：`PING` 响应与 `FIND_NODE` 响应携带 Vivaldi 坐标。
- `protocol_version >= 15`（`PROTOCOL_VERSION_GENERIC_NETPOS`）：改用通用标签列表格式：`uint8 num_entries` + 若干 `(uint8 pos_type, uint8 size, byte[size])`。其中 `pos_type`: `0` = NONE、`1` = VIVALDI_V1、`5` = VIVALDI_V2。
- `VIVALDI_V1` 载荷固定 16 字节：4 个大端 IEEE-754 `float32`（`x`, `y`, `h`, `error`）。
- `protocol_version >= 16`：`FIND_VALUE` 响应在返回联系人列表（`is_value == false`）时也附带 Vivaldi 坐标。
- `protocol_version < 51` 时若缺少 V1 坐标，发送端会强制追加一条全 `NaN` 的 V1 记录；`protocol_version >= 51` 起变为可选。

---

## 5. 节点 ID 生成与防伪造（Anti-Spoofing）

### 5.1 节点 ID 计算（`DHTUDPUtils.getNodeID`）

节点 ID 为 20 字节 SHA-1 摘要，输入字符串 `key` 按协议版本和地址族生成（Sybil 攻击防护逐渐增强）：

1. **特殊引导节点特例**：若地址为未解析主机名 `"dht6.biglybt.com"`，则 `key = "IPv6SeedHack"`。
2. **`proto >= 50`（`PROTOCOL_VERSION_RESTRICT_ID3`）且为 IPv4**：采用分层取模方案抑制同一 IP 或端口段内的大量伪造 ID：
   - 常量：`K2 = 2500`, `K3 = 50`, `K4 = 5`。
   - 从端口开始逐字节混合 IPv4 字节 `b[3]`、`b[2]`、`b[1]`、`b[0]` 并取模（`b[3]` 层 `% K3`，`b[2]` 层 `% K2`，`b[1]`、`b[0]` 原样左移拼入高 16 位），最终 `key = String.valueOf(result)`。
3. **`proto >= 50` 且为 IPv6，或 `proto >= 33`**：`key = ia.getHostAddress() + ":" + (port % 8)`。
4. **`proto >= 32`**：`key = ia.getHostAddress() + ":" + (port % 1999)`。
5. **更早版本**：`key = ia.getHostAddress() + ":" + port`。
6. 最终输出：`NodeID = SHA-1(key.getBytes())`。

### 5.2 Anti-Spoofing 令牌（`random_id` / `spoof_id`）

为了防止 IP 欺骗攻击者随意向远端节点写入数据（`STORE` / `KEY_BLOCK`），每个节点本地维护一个随机生成的 16 字节密钥 `spoof_key`：

- **Type 1（`RANDOM_ID_TYPE1`，线上 `int32`）**：
  - 将 `spoof_key` 的副本与远端联系人 IP 地址字节（不含端口）逐字节异或。
  - 计算 `data_out = MD5(data_in)`。
  - 取 `data_out` 前 4 字节按大端序组成 `int32` 作为 `random_id`。
  - 通过 `FIND_NODE` 响应下发给请求方，请求方在随后的 `STORE` / `KEY_BLOCK` 请求中必须原样回传。
- **Type 2（`RANDOM_ID_TYPE2`，8 字节内部校验）**：
  - 将 `spoof_key` 副本与 `contact.getID()`（最多前 16 字节）逐字节异或，取 `MD5` 结果的前 8 字节进行字节比对。

---

## 6. 存储模型、分散化（Diversification）与 DDB 键派生

### 6.1 存储限制与生命周期（`DHTDBImpl.java`）

- 单值最大字节数：`DHT.MAX_VALUE_SIZE = 512` bytes。
- 最大存活时间：`MAX_VALUE_LIFETIME = 72h`（`3 * 24 * 60 * 60 * 1000` ms）。
- 原始发布重发布宽限期：`ORIGINAL_REPUBLISH_INTERVAL_GRACE = 1h`。
- 本地数据库总容量上限：`MAX_TOTAL_SIZE = 4 MiB`。
- 缓存过期检查最小间隔：`MIN_CACHE_EXPIRY_CHECK_INTERVAL = 1 min`。
- `replication_control`（`proto >= 24`，1 字节）：`0xFF` 表示默认；否则高 4 位表示重发布小时数（`1..14`），低 4 位表示目标副本数（`0..15`）。
- 时差补偿：接收 `STORE` 时对 `creation_time` 执行 `+clock_skew` 调整；发送 `FIND_VALUE` 响应时执行 `-clock_skew` 调整。

### 6.2 值标志位（`DHT.FLAG_*`）

线上 `DHTTransportValue.flags` 仅序列化 `short` 的**低字节**：

| 标志位 | 值 | 是否上线序列化 |
|---|---|---|
| `FLAG_NONE` / `FLAG_SINGLE_VALUE` | `0x0000` | 是 |
| `FLAG_DOWNLOADING` | `0x0001` | 是 |
| `FLAG_SEEDING` | `0x0002` | 是 |
| `FLAG_MULTI_VALUE` | `0x0004` | 是 |
| `FLAG_STATS` | `0x0008` | 是 |
| `FLAG_ANON` | `0x0010` | 是 |
| `FLAG_PRECIOUS` | `0x0020` | 是 |
| `FLAG_BRIDGED` | `0x0040` | 是 |
| `FLAG_PUT_AND_FORGET` | `0x0100` | **否**（仅本地） |
| `FLAG_OBFUSCATE_LOOKUP` | `0x0200` | **否**（仅本地） |
| `FLAG_LOOKUP_FOR_STORE` | `0x0400` | **否**（仅本地） |
| `FLAG_HIGH_PRIORITY` | `0x0800` | **否**（仅本地） |

### 6.3 分散化机制（Diversification）

当单个键的读取频率或存储体积过高时，为避免热点节点过载，AzDHT 引入三种分散化类型：

- `DT_NONE = 1`：不分散，直接读写原始键。
- `DT_FREQUENCY = 2`：频次分散。触发阈值：3 个采样周期内读取速率超过 `30` 次/分钟（`LOCAL_DIVERSIFICATION_READS_PER_MIN = 30`）。
- `DT_SIZE = 3`：体积分散。触发阈值：单键总大小超过 `32768` 字节（32 KiB）或条目数超过 `2048`（`32768 / 16`）。

分散化键派生公式（`DHTPluginStorageManager.java`）：

```text
diversified_key = SHA-1(key_in || byte(offset))    // offset ∈ {0..9}, DIV_WIDTH = 10
```

- `DT_FREQUENCY`：写入（PUT）时向全部 `10` 个偏移量写入副本；读取（GET）时随机选取 `1` 个偏移量。
- `DT_SIZE`：写入（PUT）时固定持久化 `2` 个不同的随机偏移量（`fixed_put_offsets`）；读取（GET）时随机选取 `2` 个偏移量（`DIV_FRAG_GET_SIZE = 2`），在 `exhaustive` 模式下扫描全部 `10` 个偏移量。
- 过期策略：`DIV_EXPIRY_MIN = 48h`，叠加 `DIV_EXPIRY_RAND = 24h` 随机抖动。

### 6.4 DDB 键派生（`DDBaseHelpers`）

1. 应用层键编码（`DDBaseHelpers.encode`）：
   - `byte[]` -> 原样使用字节数组。
   - `String` -> UTF-8 字节数组。
   - Java 基本包装类型（`Byte`, `Short`, `Integer`, `Long`, `Float`, `Double`, `Boolean`）-> 明确拒绝（`"not supported yet!"`）。
   - 其他对象 -> 使用 Java `ObjectOutputStream` 序列化。
2. DHT 键编码（`DHTControlImpl.encodeKey`）：当 `encode_keys` 为真（默认 `1`）时，取 `SHA-1(key_bytes)` 作为 20 字节 DHT 键。
3. Transfer 类型键（`DDBaseHelpers.getKey`）：先通过 `xfer_migration` 映射将 BiglyBT 类名还原为历史 Azureus 类名（例如 `com.biglybt.pifimpl.local.ddb.DDBaseTTTorrent` -> `org.gudy.azureus2.pluginsimpl.local.ddb.DDBaseTTTorrent`），再计算 `SHA-1(legacy_class_name.getBytes())`。

---

## 7. `DHTUDPPacketData` 分片数据传输层（`ACT_DATA = 1035`）

由于普通 `STORE` / `FIND_VALUE` 单值受限于 `512` 字节，AzDHT 提供了 `DHTUDPPacketData` 通道，用于在两个节点之间按分片传输较大的应用层数据（例如 `azmsgsync` 同步消息或 Torrent 元数据）。

- **双向均使用 Request 头部**：`DHTUDPPacketData` 继承自 `DHTUDPPacketRequest`，因此无论是请求还是响应，头部均为 44 字节（IPv4）/ 56 字节（IPv6），`action = 1035`。
- **四种包类型（`packet_type`）**：
  - `PT_READ_REQUEST = 0x00`
  - `PT_READ_REPLY = 0x01`
  - `PT_WRITE_REQUEST = 0x02`
  - `PT_WRITE_REPLY = 0x03`
- 同一次写入的所有分片共用一个 `connection_id`，每个数据报使用独立的 `transaction_id`。反向写入另取一个 `connection_id`，避免按连接重组时丢失分片。
- **调用应答**：`call()` 使用 `PT_WRITE_REQUEST`。接收方用 `PT_WRITE_REPLY` 确认收到的字节范围，确认包可带非零 `length` 和空 `data`。应答正文由对方另发 `PT_WRITE_REQUEST`。按远端地址、`transfer_key` 和本次随机 `key` 关联请求，按偏移重组完毕后再交给上层。普通 `read()` 仍使用 `PT_READ_REPLY`。
- **分片字段**：携带 `transfer_key`（最长 64 字节，通常为 20 字节 SHA-1）、`key`（`proto >= 24` 时最长 255 字节，否则 64 字节）、`start_position`（`int32`）、`length`（`int32`）、`total_length`（`int32`）以及 `data`（`uint16` 长度 + 切片字节）。
- **容量上限**：
  - `MAX_DATA_SIZE = 1400 - 26 - 1 - 21 - 21 - 14 = 1317` 字节（源码公式中引用了低估的 `DHTUDPPacketReply.DHT_HEADER_SIZE = 26`）。
  - `DHTTransferHandler.MAX_TRANSFER_QUEUE_BYTES = 8 * 1024 * 1024`（8 MiB）。
- **典型上层消费者**：`BiglyBT-plugin-azmsgsync` 的 `MsgSyncPlugin` 通过 `((DDBaseImpl)plugin_interface.getDistributedDatabase()).getDHTPlugin()` 获取公网 `DHTPlugin`，或通过 `getUtilities().getDistributedDatabases(new String[]{ AT_I2P })` 获取 I2P DDB 实例。

---

## 8. 与周边插件的架构边界

| 插件 | 与 AzDHT / DDB 的关系 |
|---|---|
| **`BiglyBT-plugin-mlDHT`** | 实现标准 BitTorrent Mainline DHT（BEP-5，独立的 UDP bencoded 协议），与 AzDHT/DDB 线协议完全不同。它仅通过 `AlternativeContactHandler` 注册 `AT_MLDHT_IPV4 (1)` 和 `AT_MLDHT_IPV6 (2)` 接入 `DHTTransportAlternativeNetwork` 进行跨网络节点互换。 |
| **`BiglyBT-plugin-azutp`** | 提供 uTP 传输层插件，独立于 AzDHT/DDB 的 PRUDP UDP 线协议。 |
| **`BiglyBT-plugin-aznettorbrowser`** | 提供 Tor 浏览器/网络辅助能力，独立于 AzDHT/DDB 线协议。 |
