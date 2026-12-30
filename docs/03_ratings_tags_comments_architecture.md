# BiglyBT 去中心化种子评分（`azrating`）、标签交换与共享（`RelatedContentManager`）及种子评论架构文档

> **来源与验证基线**：本文档基于 BiglyBT 源码（`RelatedContentManager.java`、`RelatedContent.java`）及逆向分析笔记整理，所有常量、字段名、比特掩码与协议行为均已与源码核对一致。

---

## 1. 总体架构概览

BiglyBT 将去中心化元数据能力拆分为三个彼此解耦的子系统，均依托 **BiglyBT DHT / DDB（Distributed Database）** 或 **`azmsgsync` 聊天同步层** 实现，**没有任何标准 BitTorrent Peer Wire 扩展消息用于评分、标签或评论**：

| 子系统 | 底层传输/存储 | 关键命名空间 / Key 格式 | 匿名写入标志 | 作用域 |
| :--- | :--- | :--- | :--- | :--- |
| **Torrent Ratings（`azrating` v1.9）** | DDB / BiglyBT DHT | `infohash[0..19] \|\| ".rating"`（27 字节原始拼接后经 SHA-1 哈希） | `DHT.FLAG_SINGLE_VALUE \| DHT.FLAG_ANON` = `0x0010` | 去中心化（公共 / 匿名网络） |
| **Torrent Tag Exchange（`RelatedContentManager` + `TagTypeSwarmTag`）** | BiglyBT DHT（RCM 关联记录） | `("az:rcm:assoc:" + UPPER_HEX(infohash)).getBytes("UTF-8")`（53 字节） | `DHTPlugin.FLAG_ANON` = `0x0010` | 去中心化（按网络位掩码区分） |
| **Torrent Comments（机制一：`azrating` 内嵌评论）** | DDB / BiglyBT DHT | 同 `azrating`（字段 `"c"`） | `0x0010` | 去中心化 |
| **Torrent Comments（机制二：`BuddyPluginBeta` / `azmsgsync`）** | `azmsgsync` 分布式消息通道 | `"Download: " + torrent_name + " {" + UPPER_HEX(infohash) + "}"` | 依赖所属网络（公共/I2P） | 去中心化（仅非私有种子） |
| **Torrent Comments（机制三：`AT_USER_COMMENT`）** | 本地 `DownloadManagerState` | `DownloadManagerState.AT_USER_COMMENT = "comment"` | 不适用（不联网） | 仅本地 |

---

## 2. 去中心化种子评分（`azrating` v1.9）

### 2.1 Key 派生与存储模型

BiglyBT 的评分插件 `azrating` 通过 `KeyGenUtils.buildRatingKey` 构造分布式数据库键：

- **原始 Key**：将 20 字节的 `infohash[0..19]` 与 ASCII 字符串 `".rating"`（7 字节）直接拼接，得到 **27 字节** 原始字节串。
- **DHT 寻址**：该 27 字节原始键由 DDB/DHT 层执行 SHA-1 哈希后定位目标 DHT 节点。
- **写入标志**：`FL_ANON` 映射为 `DHT.FLAG_SINGLE_VALUE | DHT.FLAG_ANON` = `0x0010`，用于将评分条目标记为单值匿名发布（避免直接关联发布者身份）。

### 2.2 Bencode Value 数据结构（`RatingData.java`）

每条评分记录为一个 Bencode 字典：

| Key | 类型 | 语义与约束 |
| :--- | :--- | :--- |
| `"s"` | Integer | 评分值，范围 `1..5`（`MAX_SCORE = 5`）。`0` 表示未评分，**不会**被发布到 DHT。 |
| `"n"` | Byte String (UTF-8) | 昵称。当评论 `"c"` 为空时该字段为空字符串 `""`；默认值为 `"Anonymous"`。 |
| `"c"` | Byte String (UTF-8) | 评论正文。UI 软上限约 `150` 字符；DDB 单条记录硬上限为 **509 字节**。 |

### 2.3 重发布周期、聚合计算与网络路由策略

- **重发布周期**：
  - 原始发布条目（original）：每 **8 小时** 重发布一次。
  - 缓存条目（cache）：每 **30 分钟** 重发布一次。
- **评分聚合算法**：收集到的所有记录中，仅对 `score > 0` 的有效值求**算术平均值**，展示时截断（truncate）至小数点后 **1 位**。
- **Public vs I2P 路由策略**：
  - **写入（Write）**：下载评分时向所有活跃的 DDB（公共网络与 I2P 等）写入。
  - **读取（Read）**：优先从 `AT_PUBLIC` 网络读取评分记录。

---

## 3. 种子标签交换与共享（`RelatedContentManager` + `TagTypeSwarmTag`）

### 3.1 设计本质

BiglyBT 的 Swarm Tag（群标签）交换**完全通过 BiglyBT DHT 的 RCM（Related Content Manager）关联记录实现**。BitTorrent Peer Wire 协议中**不存在**任何用于交换标签的消息类型。

- **DHT Key**：`("az:rcm:assoc:" + UPPER_HEX(infohash)).getBytes("UTF-8")`
  - 前缀 `"az:rcm:assoc:"` 占 13 字节，大写十六进制 `infohash` 占 40 字节，总计 **53 字节**。
- **DHT 操作标志**：
  - 写入：`DHTPlugin.FLAG_ANON`（`0x0010`）。
  - 读取：`DHTPlugin.FLAG_SINGLE_VALUE`（`0x0000`）。

### 3.2 核心常量（已与源码核对）

| 常量 | 源码位置 | 值 | 说明 |
| :--- | :--- | :--- | :--- |
| `MAX_TITLE_LENGTH` | `RelatedContentManager.java:86` | `80` | 相关种子标题 `"d"` 最大字符长度（超出则截断） |
| `NET_PUBLIC` | `RelatedContentManager.java:162` | `0x01` | 公共网络位掩码 |
| `NET_I2P` | `RelatedContentManager.java:163` | `0x02` | I2P 网络位掩码 |
| `NET_TOR` | `RelatedContentManager.java:164` | `0x04` | Tor 网络位掩码 |
| `MAX_TAG_LENGTH` | `RelatedContentManager.java:4615` | `20` | 单个标签 UTF-8 编码最大字节数 |
| `MAX_TAGS_TOTAL_LENGTH` | `RelatedContentManager.java:4616` | `64` | 单个标签二进制块（`"m"` 或 `"g"`）最大总字节数 |
| `VERSION_INITIAL` | `RelatedContent.java:31` | `0` | 初始记录版本 |
| `VERSION_BETTER_SCRAPE` | `RelatedContent.java:32` | `1` | 包含聚合 scrape（`getCachedAggregateScrapeSeedsLeechers`）的记录版本 |

### 3.3 Bencode 关联记录 Schema

每条挂载在 `az:rcm:assoc:<FROM_HASH>` 下的值均为一个 Bencode 字典（`map`），描述一条从源种子 `from_download` 指向目标种子 `to_download` 的关联边：

| Key | 类型 | 必填/条件 | 语义 |
| :--- | :--- | :--- | :--- |
| `"d"` | Byte String (UTF-8) | 必填 | 目标种子标题，截断至 `MAX_TITLE_LENGTH = 80` 字符 |
| `"r"` | Integer | 必填 | 随机去重整数：`Math.abs(to_info.getRand() % 1000)`；接收端按 `title + " % " + rand` 去重 |
| `"h"` | Byte String (20 bytes) | 与 `"t"` 互斥 | 目标种子 20 字节原始 infohash（当 `tracker == null` 时填入） |
| `"t"` | Byte String (UTF-8) | 与 `"h"` 互斥 | 目标 tracker host（当 `tracker != null` 时填入） |
| `"p"` | Integer | 条件（`level == 0` 且 `hours > 0`） | 创建时间，单位为小时（`creationDate / 3600`） |
| `"v"` | Integer | 条件（`version > 0`） | 版本号：`0` = `VERSION_INITIAL`（默认值可省略），`1` = `VERSION_BETTER_SCRAPE` |
| `"l"` | Integer | 条件（`leechers > 0`） | Leechers 数量 |
| `"z"` | Integer | 条件（`seeds > 0`） | Seeds 数量 |
| `"s"` | Integer | 条件（`size != 0`） | 种子总大小（字节） |
| `"k"` | Byte String | 条件 | 二级 RCM tracker 查找键（解码端校验长度须为 4 的倍数，否则忽略） |
| `"w"` | Byte String | 条件 | 二级 RCM web seed 查找键（解码端校验长度须为 4 的倍数，否则忽略） |
| `"g"` | Byte String | 条件 | **目标种子**（`to_download`）的二进制编码标签列表 |
| `"m"` | Byte String | 条件 | **源种子**（`from_download`，即 DHT Key 对应的种子）的二进制编码标签列表 |
| `"b"` | Integer | 条件（含 `"m"` 时） | 发布者分桶标识：`from_info.getRand() % 100` |
| `"o"` | Integer | 条件（`nets != NET_PUBLIC`） | 网络位掩码字节（`nets & 0xff`：`0x01`=Public、`0x02`=I2P、`0x04`=Tor；纯 `NET_PUBLIC` 时省略） |

### 3.4 标签二进制编码格式（`"m"` 与 `"g"`）

为在 DHT 单值大小受限的条件下尽可能多地携带标签，`encodeTags()` 采用紧凑的**长度前缀二进制流**：

```text
+--------+-------------------+--------+-------------------+-----+
| len_0  | utf8_bytes_0      | len_1  | utf8_bytes_1      | ... |
| 1 byte | len_0 bytes       | 1 byte | len_1 bytes       |     |
+--------+-------------------+--------+-------------------+-----+
```

编码与解码规则：
1. **预处理与随机打乱**：标签先转换为小写并经 `Collections.shuffle(temp)` 打乱顺序，避免每次发布都因总长度截断而只保留排在前面的标签。
2. **单标签截断（`truncateTag`）**：先将字符数截断至 `MAX_TAG_LENGTH = 20`，再逐字符回退直至 UTF-8 字节长度 `<= 20`。
3. **总长度上限**：输出缓冲区总大小固定为 `MAX_TAGS_TOTAL_LENGTH = 64` 字节。依次写入 `<uint8 length L><L bytes UTF-8>`；若剩余空间 `< L + 1` 则立即停止（`break`）。
4. **解码校验（`decodeTags`）**：逐项读取无符号字节 `tag_len = bytes[pos++] & 0xff`；若 `tag_len > MAX_TAG_LENGTH (20)` 则中止解码，忽略后续损坏数据。

### 3.5 内部合成标签（Synthetic Tags）

`RelatedContentManager` 在构建上传标签列表时会注入形如 `_*_`（`startsWith("_") && endsWith("_")`）的内部合成标签，用于表达种子元特征：

- 源码已确认的合成标签：
  - `"_hybrid_"`（`RelatedContentManager.java:4588`）
  - `"_v2_"`（`RelatedContentManager.java:4592`）
- 笔记中记录的其他合成标签（网络标识）：
  - `"_i2p_"`、`"_tor_"`

在将从 DHT 发现的群标签写入本地 `DownloadManagerState.AT_SWARM_TAGS`（最多保留 **16** 个标签）时，所有匹配 `startsWith("_") && endsWith("_")` 的合成标签都会被过滤掉，不会暴露为用户可见的普通群标签（`TagTypeSwarmTag`）。

### 3.6 概率性发布节流（Probabilistic Publish Throttling）

发布一条 `az:rcm:assoc:` 记录前，节点会先对目标 Key 执行一次最多 `max_hits = 30`、超时 `30,000 ms` 的 `DHTPlugin.FLAG_SINGLE_VALUE` 查询，以收集已有记录、统计命中数 `hits`、检测 DHT Key 是否已发生多样化（`diversified`），并顺带吸收其他节点发布的标签。

写入决策逻辑（`RelatedContentManager.java:1568–1586`）：

- **阈值 `f_cutoff`**：若当前发布者携带了源种子标签（`my_tags.size() > 0`），则 `f_cutoff = 20`；否则 `f_cutoff = 10`（优先允许携带标签信息的高价值记录写入）。
- 若 `diversified == true` 或 `hits >= f_cutoff`：**不发布**（`do_it = false`）。
- 若 `hits <= f_cutoff / 2`：**直接发布**（`do_it = true`）。
- 若 `f_cutoff / 2 < hits < f_cutoff`：**概率发布**，条件为：
  ```java
  RandomUtils.nextInt(hits - (f_cutoff / 2) + 1) == 0
  ```
  即随着 DHT 中已有记录数逼近 `f_cutoff`，发布概率呈 `1 / (hits - f_cutoff/2 + 1)` 衰减，从而在不依赖中心协调器的前提下抑制热门种子的 DHT 写入风暴。

---

## 4. 三种种子评论机制

BiglyBT 中存在三套相互独立的“种子评论”机制，各自承担不同职责：

### 4.1 机制一：`azrating` 内嵌评论（DDB）
- **载体**：与评分共用同一个 DDB 条目 `infohash[0..19] || ".rating"` 中的 `"c"` 字段。
- **发布前提**：必须同时给出有效评分 `score >= 1`（`score == 0` 永不发布）。
- **限制与隐私**：UI 软上限约 `150` 字符，DDB 总上限 `509` 字节；使用 `FLAG_ANON = 0x0010` 匿名写入。
- **定位**：轻量级、随评分一起分发的短评摘要。

### 4.2 机制二：`BuddyPluginBeta` / `azmsgsync` 逐种子聊天室与交叉发布
- **通道键生成**（`BuddyPluginUtils.getChatKey(Torrent)`）：
  ```text
  "Download: " + torrent_name + " {" + UPPER_HEX(infohash) + "}"
  ```
  对于私有种子（private torrent），该函数返回 `null`，不会创建聊天室。
- **跨机制联动（Cross-Posting）**：当用户通过 `azrating` 写入评分时，BiglyBT 会将评分信息交叉发布到对应的逐种子 `azmsgsync` 聊天室：
  - 消息文本格式：`"Rating: <score>[, <comment>]"`
  - 元数据标志：`flags = {"o": 1}`
- **来源标志 `"o"`（Origin Flag）取值**：
  | `"o"` 值 | 含义 |
  | :---: | :--- |
  | `0` | 普通用户消息（`user`） |
  | `1` | 评分交叉发布（`ratings`） |
  | `2` | 做种请求（`seed_req`） |
  | `3` | 订阅通知（`subs`） |
  | `4` | 搜索相关（`search`） |
- **定位**：支持多轮互动、无评分门槛、可跨子系统汇聚事件的实时讨论空间。

### 4.3 机制三：本地私有备注（`AT_USER_COMMENT`）
- **存储位置**：`DownloadManagerState.AT_USER_COMMENT = "comment"`。
- **网络可见性**：**仅限本地**，不会通过 DHT、`azmsgsync` 或任何 Peer Wire 协议广播或同步。
- **定位**：供用户记录个人分类备注或私密说明。

---

## 5. 实现核对与未验证项

- **已验证项**：`MAX_TITLE_LENGTH = 80`、`VERSION_INITIAL = 0`、`VERSION_BETTER_SCRAPE = 1`、`NET_PUBLIC = 0x01`、`NET_I2P = 0x02`、`NET_TOR = 0x04`、`MAX_TAG_LENGTH = 20`、`MAX_TAGS_TOTAL_LENGTH = 64`、`"m"`/`"g"` 二进制编解码、`"d"`/`"r"`/`"h"`/`"t"`/`"p"`/`"v"`/`"l"`/`"z"`/`"s"`/`"k"`/`"w"`/`"b"`/`"o"` 字典键、`"f_cutoff"` 概率发布节流、以及 `"_hybrid_"` / `"_v2_"` 合成标签注入均已在 `RelatedContentManager.java` 与 `RelatedContent.java` 中直接核对。
- **参考限制**：`azrating`（`KeyGenUtils.java`、`RatingData.java`）与 `BuddyPluginUtils.getChatKey` 相关细节基于 `_notes_ratings_tags_comments.md` 逆向笔记；`"_i2p_"` 与 `"_tor_"` 在 `RelatedContentManager.java` 当前 grep 中未直接命中，可能定义于其他辅助类或上游版本。
