# BiglyBT 去中心化社区聊天架构详解（`azmsgsync` + `BuddyPluginBeta`）

本文档基于 BiglyBT 主仓库（`BuddyPluginBeta.java`、`CryptoECCUtils.java`、`CryptoSTSEngineImpl.java`、`BloomFilterAddOnly.java`、`AEVerifier.java`、`X962NamedCurves.java`）与官方插件仓库 `BiglyBT-plugin-azmsgsync`（`MsgSyncHandler.java`、`MsgSyncPlugin.java`）源码逆向分析编写，完整阐述 BiglyBT 去中心化社区聊天的系统分层、寻址与密钥派生、节点发现、基于布隆过滤器的 gossip 差异同步、NAT 会合穿透、密码学身份与加密信封、反垃圾限流与全局封禁机制，以及 `BuddyPluginBeta` 应用层协议设计。

---

## 1. 系统总体架构

BiglyBT 的去中心化聊天由两层解耦组件协作完成：

1. **同步传输层（`azmsgsync` 插件）**：
   - 运行在 BiglyBT 的 Distributed Database (DDB) / Kademlia DHT 之上，通过 `DHTUDPPacketData` 的 transfer handler 机制收发 RPC 负载。
   - 不依赖任何中心化服务器或 IRC 网关；每个聊天频道对应一个 20 字节的 DHT 键（`dht_listen_key`）与一个独立的对称加密上下文。
   - 核心协议版本：`VERSION = 5`，最低兼容版本 `MIN_VERSION = 4`。
   - 单频道状态上限：`MAX_MESSAGES = 128`（活跃消息）、`MAX_DELETED_MESSAGES = 128`（已删除消息签名反查 LRU）、`MAX_NODES = 128`（维护的节点表上限）、`MAX_MESSAGE_SIZE = 600` 字节（单条应用层负载上限，v3 从 350 字节提升）、`MAX_MESSSAGE_REPLY_SIZE = 4096` 字节（单次同步回复内容+控制字节上限）。

2. **应用语义层（`BuddyPluginBeta`）**：
   - 负责频道命名规范、昵称与消息格式化、动作标记（`/me`、退出、评分、做种请求、订阅、搜索）、频道消息的前后关系与序号（`pre`/`seq`）、时区偏移（`zo`）、以及好友公钥广播（`f_pk`）。
   - 将应用层 Bencode 字典序列化后放入 `azmsgsync` 消息字典的 `"c"` 字段中（`<= 600` 字节）。

---

## 2. 频道寻址、命名规范与密钥派生

### 2.1 频道类型与 `user_key` 命名规则

其中 `Constants.APP_NAME = "BiglyBT"`。常见频道的明文键 `user_key`（UTF-8 编码）如下：

| 频道类别 | `user_key` 命名格式 | 说明 |
| :--- | :--- | :--- |
| 公共社区帮助 | `"BiglyBT: General: Help"` | `COMMUNITY_CHAT_KEY`（旧版兼容 `LEGACY_COMMUNITY_CHAT_KEY = "General: Help"`） |
| 公共公告 | `"BiglyBT: General: Announce"` | `ANNOUNCE_CHAT_KEY`（旧版兼容 `LEGACY_ANNOUNCE_CHAT_KEY = "General: Announce"`） |
| Beta 测试聊天 | `"BiglyBT: Beta: Chat"` | `BETA_CHAT_KEY` |
| 国家/地区频道 | `"BiglyBT: Country: <CC>"` | `<CC>` 为国家代码 |
| 语言频道 | `"BiglyBT: Language: <lang>"` | `<lang>` 为语言代码 |
| 单种子讨论频道 | `"Download: <torrent_name> {<INFOHASH_HEX>}"` | `BuddyPluginUtils.getChatKey(Torrent)` 生成；40 位大写十六进制 infohash；私有种子返回 `null` |
| Tracker 频道 | `"Tracker: <host_suffix>"` | 按 Tracker 主机后缀聚合 |
| 管理员托管频道（Managed） | `"<base_key>[pk=<BASE32_PUBKEY>]"` | 仅指定公钥签名者具备管理/发布控制权限 |
| 只读广播频道（Read-only） | `"<base_key>[pk=<BASE32_PUBKEY>&ro=1]"` | 仅持有对应私钥的管理员可发消息，其余节点仅订阅同步 |
| 1:1 私聊频道（Private） | 16 字节密码学随机数 | 通过 `RT_DH_REQUEST`/`RT_DH_REPLY` (STS) 协商后启用 `AES-192-CBC` 独立会话 |

### 2.2 DHT 键与频道密钥派生

`azmsgsync` 使用固定的命名空间常量 `HANDLER_BASE_KEY` 对 `user_key` 进行隔离，防止不同协议在同一 DHT 中冲突：

```text
HANDLER_BASE_KEY       = "com.vuze.plugins.azmsgsync.MsgSyncHandler"
HANDLER_BASE_KEY_BYTES = SHA1(HANDLER_BASE_KEY)
                       = d436931dfa3b4cfd58c33493cf866fb4507d034c  (20 bytes)

dht_listen_key         = SHA1(user_key) XOR HANDLER_BASE_KEY_BYTES  (20 bytes)
dht_call_key           = dht_listen_key                             (同值)
peek_xfer_key          = dht_listen_key, 且 byte[1] ^= 0x01         (20 bytes)
```

公共/常规信道及 STS 握手阶段的对称密钥 `general_secret`（16 字节，用于 `AES-128-CBC`）派生方式如下：

```text
GENERAL_SECRET_RAND = 77 9a b8 fd e4 40 93 8d 58 ad f5 d4 a1 1b e1 a8  (16 bytes)

gs = copy(GENERAL_SECRET_RAND)
for i in 0 .. len(user_key)-1:
    gs[i % 16] ^= user_key[i]
general_secret = SHA1(gs)[0:16]  (16 bytes)
```

> **安全边界提示**：公共频道的 `general_secret` 仅由公开的 `user_key` 与硬编码常量确定性派生，主要作用是**防止中间节点/扫描器直接明文解析 DHT 载荷并做域隔离**，而非提供针对已知频道名的机密性。真正的端到端机密性仅在 1:1 私聊通过 `RT_DH_REQUEST`/`RT_DH_REPLY` 完成 STS 握手后获得。

### 2.3 内置频道测试向量（已由 Python 复算验证）

| `user_key` | `dht_listen_key` (20B) | `peek_xfer_key` (20B) | `general_secret` (16B) |
| :--- | :--- | :--- | :--- |
| `BiglyBT: General: Help` | `ca96a995fb8c9f0524ee1e0f3100eedd6792e6ed` | `ca97a995fb8c9f0524ee1e0f3100eedd6792e6ed` | `5486c483a44d935fc80568ecdb671cb4` |
| `General: Help` | `dfd0e6e1a179a786c2a6a6ed0af702fdbd9531f5` | `dfd1e6e1a179a786c2a6a6ed0af702fdbd9531f5` | `b89f28a2e65166b69149b3363f397fab` |
| `BiglyBT: General: Announce` | `6cfcb4795d7f1a5d19a1688cee31b5be7e455e2a` | `6cfdb4795d7f1a5d19a1688cee31b5be7e455e2a` | `4d280f4fbcac7fcc2f654dcd0479f4b1` |
| `BiglyBT: Beta: Chat` | `e6b49e17aab005d79a14e71495334f38b239d668` | `e6b59e17aab005d79a14e71495334f38b239d668` | `c9ce5b1301ef0487c12435915be3c6f6` |

---

## 3. 节点发现与 DHT 注册

这里的 `dht_listen_key` 是应用层键。DDB 会对它再做一次 SHA-1，因此底层 `FIND_VALUE` 和 `STORE` 的路由键是 `SHA1(dht_listen_key)`。直接使用原始键接口时需自行计算这一步。同步的 `ACT_DATA.transfer_key` 仍使用 `dht_listen_key`，每次调用另生成随机的 `key`。

1. **DHT 键值注册（Announce）**：
   - 每个节点拥有一个 8 字节随机节点标识 `node_uid`（字段 `"u"`）。
   - 若键未被 DHT diversify（分散化），节点执行：
     `dht.put(dht_listen_key, BEncoder.encode({"u": my_uid}), FLAG_SINGLE_VALUE)`，其中 `FLAG_SINGLE_VALUE = 0x0000`。
2. **节点发现（Lookup）**：
   - 节点调用 `dht.get(dht_listen_key, ..., max_values=32, timeout=60000ms)` 拉取最多 32 个活跃联系人。
   - 每个返回的 value 为 Bencode 字典 `{"u": <8-byte node UID>}`。
3. **联系人地址映射（Contact Map）**：
   - 在 `"k"`（消息携带发送方地址）、`"c"`（节点推荐 `"n"`）、`"z"`（NAT rendezvous）等字段中使用统一格式：
     - `"v"`: 整型协议版本
     - `"p"`: 整型 UDP 端口
     - `"a"`: 4 字节 IPv4 或 16 字节 IPv6 原始地址（或 `"h"`: UTF-8 主机名）
4. **轻量探测（Peek RPC）**：
   - 在不完整加入频道的情况下，节点可向 `peek_xfer_key` 发起 `read()` 请求以获取频道活跃度与最新消息指纹：
     - 请求：`{"r": <16B rand>, "k": <20B peek_xfer_key>}`
     - 回复：`{"t": total_nodes, "l": live_nodes, "e": estimate, "m": msg_count, "s": <opt last_sig>, "p": <opt last_pk>}`

---

## 4. Gossip 与布隆过滤器差异同步

### 4.1 同步 RPC 流程

同步请求通过 `contact.call(dht_call_key, encrypted_bytes, ...)` 发起，消息类型为：
- `RT_SYNC_REQUEST = 0`
- `RT_SYNC_REPLY = 1`
- `RT_DH_REQUEST = 2`
- `RT_DH_REPLY = 3`

响应状态 `"s"`：`STATUS_OK = 1`、`STATUS_LOOPBACK = 2`（回环检测到自身）。

#### `RT_SYNC_REQUEST` 核心字段
- `"v"`: 协议版本（`5`）
- `"t"`: `0`
- `"u"`: 发起方 8 字节 `node_uid`
- `"q"`: 6 字节请求 ID
- `"b"`: `BloomFilterAddOnly` 的 Bencode 字典，编码本地已持有的消息集合（配合 8 字节随机盐 `"r"` 避免长期固定过滤器碰撞）
- `"r"`: 8 字节随机盐（salt）
- `"m"`: 当前活跃消息数量
- `"p"`: 距上次同步新增/新消息计数（若 `> MAX_MESSAGES`，对方会触发历史记录逻辑 `record_history = true`）
- `"o"`: 可选，本地最老消息的年龄（秒）
- `"z"`: 可选，NAT rendezvous 联系信息

#### `RT_SYNC_REPLY` 核心字段
- `"t"`: `1`
- `"s"`: `1` (`STATUS_OK`) 或 `2` (`STATUS_LOOPBACK`)
- `"m"`: 缺失消息字典列表 `[<msg_dict>, ...]`
- `"z"`: 可选，当消息列表较大时使用 `gzip(bencode({"m": [...]}))` 压缩传输（4096 字节只计消息内容与编码后的控制字典，解压上限需另设）
- `"x"`: 可选，指示后续是否还有更多消息（`more_to_come`）
- `"n"`: 节点推荐对象 `{"u": <8B node_uid>, "c": <contact_map>}`，驱动局部 gossip 拓扑演化

### 4.2 `BloomFilterAddOnly` 哈希算法

[原生同步处理器](https://github.com/BiglySoftware/BiglyBT-plugin-azmsgsync/blob/master/com/vuze/plugins/azmsgsync/MsgSyncHandler.java#L4059-L4065) 对每条已知消息复制完整 DER 签名 `s`，将前 8 字节与本轮随机盐 `r` 逐字节异或，再把修改后的完整签名加入过滤器。响应端按相同步骤检查成员关系。这里要区分 8 字节传输 ID、12 字节会话引用和变长的签名。

BiglyBT 采用只增型单比特布隆过滤器 `BloomFilterAddOnly`，其序列化字典包含：
- `"_impl"`: `".BloomFilterAddOnly"`
- `"_max"`: 奇数整数，且 `>= 65`（位数组长度）
- `"_count"`: 当前插入元素计数
- `"map"`: 字节数组，长度 `(_max + 7) / 8`，按 **LSB-first** 位序打包（`map[index/8] |= 1 << (index%8)`）

基础哈希使用 **32 位有符号整数**（Java `int` 溢出语义）：

```text
res = 0x51f7ac81 (signed int32)
for each byte b in data:
    res = int32(res * 191 + (b & 0xff))
```

由此派生 5 个哈希索引：
`v`, `int32(v*v)`, `int32(v*2 + 51)`, `int32(v*3 + 145)`, `int32(v*5 + 216)`。
每个哈希值 `h` 映射到位下标：`index = abs(c_rem(h, _max))`（其中 `c_rem` 为向零取整的 C/Java `%` 余数语义）。

---

## 5. NAT Rendezvous 穿透机制

当节点处于受限 NAT 后无法直接接收外部 UDP 入站包时：
- 在 `RT_SYNC_REQUEST` 中通过可选字段 `"z"` 携带自身或中继/打洞辅助信息。
- 对端节点在维护 `MAX_NODES = 128` 规模的节点表时，按存活状态（`living`）、未失败（`not_failing`）、失败（`failing`）三类分级淘汰，优先保留可达且可提供中继的节点。
- 配合 `RT_SYNC_REPLY` 中的 `"n"` 节点推荐机制，形成自愈的局部覆盖网，保证 NAT 后节点也能持续拉取和扩散新消息。

---

## 6. 密码学身份、签名与加密信封

### 6.1 椭圆曲线身份：`prime192v2`

BiglyBT 全栈身份与 ECDSA 签名采用 X9.62 命名曲线 **`prime192v2`**（OID `1.2.840.10045.3.1.2`）。需要注意的是，Go、Rust、C++ (OpenSSL 3 默认 provider 等) 的标准库通常不内置该曲线，因此必须显式填入域参数（完整 hex 参数见配套 BEP 规范）。尤其需要注意：`X962NamedCurves.java` 第 41 行注释指出 BiglyBT 修正了旧版 BouncyCastle 中 `n` 的历史笔误（`F -> E`），正确阶为 `0xfffffffffffffffffffffffe5fb1a724dc80418648d8dd31`。

- **公钥格式**：未压缩点编码 `0x04 || X(24B) || Y(24B)`，共 **49 字节**。
- **消息签名**：`SHA1withECDSA`（ASN.1 DER 编码），签名原文按序拼接：
  `node_uid(8B) || message_id(8B) || content || (control_bytes if "$" present)`。

同步时，同一作者的后续消息可能省略 `p`。可按 `u` 复用先前已验证的公钥，逐条验签。字段 `a` 是消息年龄（秒），展示时间可用首次收到时间减去该年龄估算。重复同步时保留原估算值。

### 6.2 对称加密信封

| 通道模式 | 密码套件 | 密钥来源与长度 | 线格式 |
| :--- | :--- | :--- | :--- |
| 公共 / 常规 / DH 握手 / Peek | `AES-128-CBC` / `PKCS5Padding` | `general_secret` (16B) | `IV(16B) || ciphertext` |
| 1:1 私聊（STS 握手完成后） | `AES-192-CBC` / `PKCS5Padding` | `fixSecret(ecdh_secret)` (24B) | `IV(16B) || ciphertext` |

其中 `fixSecret(secret)`（`MsgSyncHandler.java`）：`AES_BYTES = 24`。若 `len == 24` 原样返回；若 `len < 24` 复制到前部右侧补零；若 `len > 24` 截取末尾 24 字节 `secret[len-24:]`。

### 6.3 1:1 私聊 STS 握手（`RT_DH_REQUEST` / `RT_DH_REPLY`）

使用 `CryptoSTSEngineImpl`（版本 `VERSION = 1`，大端序整数编码）在 `dht_call_key` 上执行两轮往返 ECDH/ECDSA 双向认证：
1. 发起方发送 `RT_DH_REQUEST`：`{"v": 5, "t": 2, "i": <8B act_id>, "u": <user_key>, "k": <sts_keys_blob>}`。
2. 响应方校验速率限制（单地址布隆过滤器计数 `> 8` 拒绝，全局活跃握手 `secret_activities.size() > 16` 拒绝），返回 `RT_DH_REPLY`：`{"t": 3, "s": 1|2, "k": <sts_keys_blob>, "a": <sts_auth_blob>}`。
3. 发起方验证对方身份公钥与目标 `target_pk` 一致后，剥离 `"k"` 填入自身 `"a": <sts_auth_blob>` 发送第二轮 `RT_DH_REQUEST`。
4. 双方校验 `auth` 签名后，调用 `fixSecret(sts.getSharedSecret())` 得到 24 字节 `AES-192-CBC` 会话密钥。

---

## 7. 反垃圾限流与 RSA 全局封禁

1. **握手与资源限流**：
   - STS 握手阶段使用 `secret_activities_bloom` 对源 IP 地址计数，单地址超过 `8` 次拒绝服务（`"Connection refused - address overloaded"`）；全局并发握手上限 `16`（`"Connection refused - peer overloaded"`）。
   - 消息表、删除表、节点表均受固定上限（128）约束，避免无界内存增长。
   - 单条消息载荷 `"c"` 严格限制 `<= 600` 字节，单次同步响应受 `MAX_MESSSAGE_REPLY_SIZE = 4096` 字节约束。
2. **RSA 全局封禁控制消息（`"$"`）**：
   - 控制字典格式：`{"t": 0, "o": 0|1, "k": <pk_bytes>, "s": <MD5withRSA sig>}`。
     - `"t"`: `0` 表示全局封禁控制指令。
     - `"o"`: `0` = 添加全局封禁（`addGlobalBan`），`1` = 解除封禁（`removeGlobalBan`）。
     - `"k"`: 被封禁节点的原始 EC 公钥字节（49B）。
     - `"s"`: 使用 BiglyBT 内置 RSA-1024 公钥（`AEVerifier.java`，指数 `e = 0x10001`）对 `UTF-8(Base32(k))` 计算的 `MD5withRSA` 签名。
   - 节点收到有效签名后更新本地 `global_bans` 集合，并抑制对应公钥发送的消息。

---

## 8. `BuddyPluginBeta` 应用层消息负载

位于 `azmsgsync` 消息字典的 `"c"` 字段内（Bencode 编码后 `<= 600` 字节）：

- `"msg"`: UTF-8 消息正文。
- `"nick"`: UTF-8 发送者昵称。
- `"pre"`: 可选，频道中上一条普通消息的应用层 ID，可以来自其他发送者。[MsgSyncPlugin.java](https://github.com/BiglySoftware/BiglyBT-plugin-azmsgsync/blob/master/com/vuze/plugins/azmsgsync/MsgSyncPlugin.java#L1023-L1028) 将签名 `s` 的前 12 字节传给聊天界面作为 ID。传输层的 `i` 为 8 字节，用于验签等操作。
- `"seq"`: 可选，沿频道历史递增。发送时从最近的正序号继续，并计入其后缺少序号的普通消息。频道没有上一条消息时省略 `pre` 和 `seq`。
- `"f"`: 可选，标志字典：
  - `"s"`: 状态（`0` = 正常，`1` = 退出 `quit`）
  - `"o"`: 消息来源类型（`0` = 普通用户，`1` = 评分 `ratings`，`2` = 做种请求 `seed_req`，`3` = 订阅 `subs`，`4` = 搜索 `search`）
  - `"f"`: 闪烁/提醒标记（`0` / `1`）
  - `"t"`: 消息类型（`0` = 普通文本，`1` = `/me` 动作消息）
- `"f_pk"`: 可选，好友公钥字节（`Base32.decode(key_str)`，仅在非默认昵称等条件下附加以防维护频道请求风暴）。
- `"zo"`: 可选，整数，仅公网频道（`AENetworkClassifier.AT_PUBLIC`）携带；由 `BuddyPluginBeta.getMyZoneOffset()` 返回，**单位为带符号秒（`ZoneOffset.getTotalSeconds()`）**，例如 UTC+9 为 `32400`，UTC-5 为 `-18000`。


### 参与者与频道链接

聊天参与者以已验签的作者公钥区分，昵称可以相同。消息中的 `f_pk` 表示对方广播好友公钥，不代表双方已加好友，也不能用于推断在线状态。示例客户端将本地星标与此字段分开保存。

公共频道链接可采用 `chat:?BiglyBT%3A%20Language%3A%20en` 或 `chat:?key=BiglyBT%3A%20Language%3A%20en`。仅对频道参数进行一次 UTF-8 URL 解码，得到 `BiglyBT: Language: en`。匿名频道和好友 URI 不应自动转到公网。

### 频道消息的显示顺序

BiglyBT 的 `BuddyPluginBeta.ChatInstance.sortMessagesSupport()` 处理整个频道历史。按 `pre` 关联已知消息，前驱先于后继。分支和独立消息链按 `seq` 合并；序号相同或任一消息同时缺少有效序号与前驱时按估算时间比较，仍相同则按本机接收顺序决定。缺少前驱的消息可在后续同步后重新归位。各客户端已收到的历史不同，界面顺序也可能不同。

Java、Go、Rust、C++ 的消息列表均按上述会话顺序合并。接收旧版 SDK 消息时也接受 8 字节的传输 ID 引用。分支按链头比较，不能把混合的序号和时间比较规则直接用于全局排序。

Java SDK 的 `getHistory(false)` 使用会话顺序，`getHistory(true)` 只按估算发送时间升序排列。两者均保留最多 512 条展示记录，传输缓存仍为 128 条。

## 发布与显示

本机签名后保留消息，发起同步以便对端发现差异。对端回拉时优先提供本机最新消息，再填充历史，`x` 记录超出预算的消息数。首次介绍作者时同时携带公钥 `p` 和联系人 `k`。本机联系人使用当前传输的对外地址、UDP 端口和 DHT 协议版本。转发时保留原作者的联系人。

Java 示例的「对端已确认接收数据」表示至少一个节点确认收到了包含该消息的完整反向写入。签名验证、转发和阅读情况仍未知。命令行使用 `chat-send` 时可通过 `--wait` 延长在线时间，供其他节点拉取。

昵称为空时，取签名公钥下标 8、9、10 的字节，拼成六位大写十六进制字符串，如 `A56C73`。短名称可能重复，按完整公钥区分成员。Java 使用 `getDisplayName()`，Go 使用 `DisplayName()`，C++ 使用 `display_name()`，Rust 将解码出的昵称传给 `display_name(&nick)`。Rust 中手动构造 `ChatMessage` 时需填写新增的 `contact_version`，表示联系人使用的 DHT 协议版本。跨客户端测试可加入公开频道「示例客户端测试频道」。
