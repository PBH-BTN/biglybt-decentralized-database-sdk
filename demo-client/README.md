# BiglyBT 社区桌面客户端

使用 JDK 17 或更高版本，在 demo-client 目录执行

~~~powershell
./build.ps1
java -jar build/demo-client-test.jar
~~~

构建脚本从 ../sdks/java/src/main/java 编译并打包 SDK。无需安装 BiglyBT。

- 启动时自动加入公开的「示例客户端测试频道」。点击「BiglyBT 社区」进入 BiglyBT: General: Help。回车发送。每条消息按系统本地时区显示日期和时间。带“约”的时间由首次同步时对方报告的消息年龄推算。
- 输入 40 位十六进制 v1 infohash，点击「查询评分」读取 DDB 的五分制评分和评语。
- 「仅凭哈希加入」同时查分并向 itorrents.org 请求 .torrent，校验 info 字典的 SHA-1 后用原名生成频道。缓存可能缺失或不可达。此操作会向第三方披露哈希。
- 已知原名时使用「按原名加入并查分」，无需第三方查询。名称必须与元数据一致，包括大小写和空格。仅用于公开种子，手填时无法检测私有标志。

聊天记录右上角默认选择「按时间」，按估算发送时间从早到晚显示。切换到「会话顺序」可优先保留前后消息的关联。补到的旧消息会插入对应位置。每个会话最多显示 512 条消息。

每次加入或单独查询会结束上次会话并清空显示。消息仅驻留内存，离开后其他节点无法再从本机拉取。同步成功仅表示收到了节点回复。请保持在线并确保 UDP 可达。默认使用网络 4 和 dht.biglybt.com:6881，可在界面更换引导节点。固定本地 UDP 端口可运行 java -Dport=49001 -jar build/demo-client-test.jar。

## 频道与参与者

右侧「参与者」按已验签的作者公钥分组，消息数来自当前展示历史。同名用户可以分别出现。好友键列的 `+` 表示对方广播过 `f_pk`。星标按作者公钥保存在本机，不会发送好友请求，也不会读取 BiglyBT 的联系人。种子评分可在相邻标签页查看。

点击 `chat:?BiglyBT%3A%20Language%3A%20en` 可切换到 `BiglyBT: Language: en`。切换会结束当前会话。HTTP、HTTPS 和磁力链接在确认后交给系统打开。当前仅支持公开频道，不处理匿名和好友专用 URI。

## 双栈与节点统计

勾选 IPv6 后，下次连接默认引导节点会同时尝试 IPv4 网络 4 和 IPv6 网络 3（`dht6.biglybt.com:6881`）。分别使用独立 UDP 端口和路由表，共享频道身份、消息和去重记录。失败的网络独立延迟 3 秒、12 秒、随后每 60 秒重试，断开时停止。任意一路成功即可启动聊天，评分查询使用先成功的网络。自定义 IPv4 引导地址不会自动联系公共 IPv6 节点，可用 `-Ddemo.seed6=主机名 -Ddemo.port6=6881` 指定对应 IPv6 引导节点。

DHT 联系人是已学习的路由记录。频道节点为滚动缓存中去重的候选地址，包括节点推荐。每次 DHT 查询最多请求 32 条记录，后台合并多个节点的结果。近两分钟响应数按成功回应过同步请求的地址去重。参与者来自消息历史，无法据此判断当前在线人数。

## 本地测试

构建后执行以下命令。需要桌面环境，测试窗口保持隐藏。使用 IPv4 和 IPv6 回环节点验证同频道收发、排序、去重、参与者、链接跳转和评分，不访问公共网络。

~~~powershell
javac -encoding UTF-8 -cp build/demo-client-test.jar -d build Smoke.java
java -cp 'build/demo-client-test.jar;build' Smoke
~~~

## 公网只读验证

以下测试使用隐藏的桌面窗口，连接默认引导节点并加入 BiglyBT: General: Help。它不注册频道、不发送聊天消息。测试最多等待 120 秒，只有收到签名有效且正文已显示的消息才通过。公网延迟和在线节点数量会影响等待时间。

~~~powershell
javac --release 17 -encoding UTF-8 -cp build/demo-client-test.jar -d build PublicSmoke.java
java -cp 'build/demo-client-test.jar;build' PublicSmoke
~~~

在具备双栈网络的环境下，可执行以下检查，要求同一次会话中 IPv4 和 IPv6 都收到成功的频道同步回复。仅有 DHT 路由记录无法通过这项检查。

~~~powershell
java '-Ddemo.requireBoth=true' -cp 'build/demo-client-test.jar;build' PublicSmoke
~~~

默认引导节点可能只响应 FIND_NODE。单独执行 SDK 的 ping 命令超时无法判断是否能加入频道。

## 测试频道和显示名称

点击「示例客户端测试频道」切换到同名公开频道，点击「BiglyBT 社区」切换到 `BiglyBT: General: Help`。切换会断开原会话并清空输入框和本地记录。其他客户端可用完全相同的中文频道名加入。请勿发送敏感信息。

消息和参与者列表在昵称为空时显示公钥偏移 8 起三个字节的大写十六进制值，例如 `A56C73`。成员仍按完整公钥区分。
