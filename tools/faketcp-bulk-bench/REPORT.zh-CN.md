# FakeTCP 点对点大文件传输：诊断、协议改进与应用层方案

分支 `agent/proto-bulk-faketcp`（基于 15772da7，只在本地提交，未推送）：

- 9cc499e9 `fake_tcp: optional size limit for tx copies and fewer bare ACKs`：协议改进，加两个开关，默认关闭
- 测试台 `tools/faketcp-bulk-bench/` 和本报告，在同一分支的下一个提交

## 1. 结论

1. **"像被 QoS 限速"的平线，以及偶发的 2–4 Mbit/s 卡死，主因是 latency-first 路由，不是运营商。** 大流量把直连链路的排队时延推高后，latency-first 把客户端的流量切到 authority 的 TCP 中继上（线上就是 VPS）。
   - 只有上行（内层 ACK）被切过去时：下载卡在 63–68 Mbit/s 的平线，没有锯齿。直连本可以跑到 86。
   - 整个上传被切过去时：变成 TCP-over-TCP，在限速或丢包线路上跌到 2–4 Mbit/s，并且一直卡着。
   - 是否切换、什么时候切换，每次运行都不一样，所以同一条线路时快时慢。
   - 客户端和网关都关掉 latency-first 后，所有测试的中继流量都是 0。100/10 下载 4 次都是 81–83（线上配置是 64–66）。20 Mbit 限速器下上传：1 份副本 15.9（线上是 3.6–4.3）。
2. **客户端 tx-copies 2 让上传减半。** 只要上行是瓶颈（窄上行、限速器，甚至干净的 100 Mbit 上行），每个大包发两份，有效带宽就只剩一半。不走中继时，干净 100 Mbit 上传 43（加了尺寸限制后 85.7）；10 Mbit 上行 4.4（8.6）；20 Mbit 限速器 8.7（16.0）。
3. **随机丢包加长 RTT，单流 Cubic 下载只有 1.6–2.6 Mbit/s**（1% 丢包、60 ms RTT，这是 Mathis 公式给出的上限）。网关只发 1 份，下载方向没有副本保护。上传方向客户端发 2 份，正好遮住了随机丢包，所以能跑到 32。内层改用 BBR 后，下载到 78–82。
4. **PMTU 低于约 1320 时，结果是 0，不是慢。** 路径 MTU 1300 时，网关发出的满尺寸 FakeTCP 段全部丢掉，下载为 0；上传正常，83.5。
5. **严格 conntrack 中间盒（假设 b）在实验里不成立**：所有 FakeTCP 测试的 INVALID 丢包都是 0。真实运营商的 DPI 没有模拟。
6. **协议改进（9cc499e9）：**
   - `--faketcp-tx-copies-max-len 400`：只给 ≤400 字节的数据报发副本（内层 ACK、控制包、交互小包），大包只发一份。上传在上行受限时翻倍。代价是随机丢包线路上的上传失去副本保护：32 → 2–2.7。内层用 BBR 时同一条件是 82.9。
   - `--faketcp-ack-every 8`：每 8 个数据段才回一个裸 raw ACK（最多攒 20 ms；本端发数据时顺带确认）。保持线上路由不变时，100/10 下载从 64–68 升到 81–82（4 次里 3 次全程稳定，1 次中途断了 4 s），原因是上行排队变短后，路由切换少了。关掉 latency-first 后，它没有额外收益（83 对 81.5）。
7. **应用层方案（"曲线救国"）：**
   - 限速器下，单条 HTTP 流已经拿到限速后有效带宽的 87–90%。发送端 pacing 只再多 ≤2%。不 pacing 的 4 连接并行反而塌到约 1/3；pacing 之后的并行只是追平单流。
   - 随机丢包下，4 连接分块并行比单流快 3–4 倍，pacing 没有作用。
   - 所以真正有用的是"分块并行 + 断点续传 + 校验"，不是 pacing。不建议在客户端核心里做 pacing 或令牌桶。

## 2. 测试台

`tools/faketcp-bulk-bench/bulk-bench.sh` 在 .111 的 GigaLab WSL 发行版里以 root 运行，用的是 Linux 网络命名空间。拓扑里有 authority（2.6.3，TCP 中继）、网关、客户端 a，后两者各自在一台严格 conntrack 的 NAT 路由器后面。`lab/` 是团队 FakeTCP 互通实验室的副本，参数和线上一致：MTU 1260，FakeTCP 打洞，客户端 2 份副本，网关 1 份，所有节点 latency-first。测试台对客户端 a 的接入链路做整形，用 iperf3 在 overlay 上测每秒吞吐。

```
bash bulk-bench.sh --bin proto-9cc499e9 --variants "udp ftc2 ftc1 ftc2s ftc2sa" \
  --conds "base asym loss police" --streams "1 4" --time 20
bash bulk-bench.sh --bin proto-9cc499e9 --variants "ftc2h ftc1h ftc2sah" --conds "asym police2"
bash bulk-bench.sh --bin proto-9cc499e9 --variants "ftc2 ftc2sa" --conds "police2 loss" \
  --app "http1 http1p aria4 aria4p" --pace 1950K
```

| 变体 | 含义 |
|---|---|
| udp | 直连走 UDP（对照） |
| ftc2 | 线上配置：FakeTCP，客户端 2 份、网关 1 份，latency-first |
| ftc1 | 客户端 1 份 |
| ftc2s | ftc2 + 客户端 `--faketcp-tx-copies-max-len=400` |
| ftc2sa | ftc2s + 两端 `--faketcp-ack-every=8` |
| ftc2h / ftc1h / ftc2sah | 同上，客户端和网关关闭 latency-first |

| 条件 | 下行/上行 | 单程时延 | 其他 |
|---|---|---|---|
| base | 100/100 Mbit | 15 ms | 干净 |
| asym | 100/10 | 15 ms | 家庭宽带形状 |
| loss | 100/100 | 30 ms | 每个方向 1% 随机丢包 |
| police | 100/100 | 15 ms | 双向令牌桶限速 20 Mbit/s，桶 12 MB |
| police2 | 100/100 | 15 ms | 同上，桶 64 KB |

整形方式：每个方向有一个速率级（htb 线速，加一个能存 50 ms 数据的字节队列）和一个时延级（netem 时延和丢包，永远不排队）。路由器关闭 GRO/GSO/TSO，按字节限速，不按包数。

输出包括：
- `cells.tsv`：每秒序列、线上字节、队列丢包、INVALID 丢包，以及 `relay_mb`（测试期间 authority 发出的字节数，也就是有多少流量走了中继）；
- `SUMMARY.md`；
- iperf3 JSON。

其他选项：
- `--via pf`：改走客户端的端口转发（smoltcp）；
- `--path-mtu`：模拟 PMTU；
- `--cc bbr`：换内层拥塞控制；
- `BENCH_DUMP=1`：在测试中途保存客户端的路由、连接、队列和 socket 状态。

## 3. 假设逐条与曲线特征

| 假设 | 结论 | 曲线特征（单流，每秒 Mbit/s） |
|---|---|---|
| (a) 运营商令牌桶 / 按流 QoS | 会造成"先快后平"，但对 UDP 和 FakeTCP 一视同仁 | 下载：1–2 s 冲到 45–78，然后平在 17–19（小桶时全程 15–17） |
| (b) DPI / 有状态中间盒 | 严格 conntrack 下不成立（INVALID 全 0）。真实 DPI 未模拟 | — |
| (c) tx-copies 2 占满上行 | **成立**：上传减半 | 10 Mbit 上行：ftc2h 全程 4–5；ftc1h 7–9 |
| (d) MTU / PMTU 黑洞 | 成立，但表现是 0，不是慢 | PMTU 1300 时下载全程 0 |
| (e) 内层 Cubic 在丢包长 RTT 下退让 | **成立** | 先冲到 6–24，几秒内衰减到 1–2，然后一直保持 |
| 新发现：latency-first 切到中继 | **成立**，"像 QoS"的主因 | 下载：先 86，某一秒跌到 20 左右，之后平在 63–68；或者一开始就平在 66。上传：0 和 4–14 交替，或者平在 3–4 |

切换的证据（BENCH_DUMP，ftc2，100/10 下载，测试中途）：
- 客户端到网关的 latency-first 下一跳是 authority；
- 客户端经 authority 的 TCP 连接发出了 14.9 MB，经直连 FakeTCP 只发了 2.7 MB；
- 下载数据本身仍然走直连。

同样的测试关掉 latency-first 后，客户端所有上行都走直连，连续 3 次每秒都在 86。限速器下的上传卡死也一样：卡在 3.6–4.3 的那几次，上传数据几乎全部经 authority 转发（`relay_mb` ≈ 有效数据量），客户端到 authority 的外层 TCP 出现 cwnd 1 和大量重传。

## 4. 数据

### 4.1 线上路由（latency-first 开），main1：cubic，20 s，Mbit/s，P1/P4 = 单流/4 流

| 条件 | 方向 | udp | ftc2（线上） | ftc1 | ftc2s | ftc2sa |
|---|---|---|---|---|---|---|
| base | 下 | 83.6 / 88.6 | 85.3 / 85.8 | 85.4 / 86.0 | 83.6 / 85.3 | 85.1 / 85.9 |
| base | 上 | 89.3 / 89.8 | 82.7 / 88.9 | 82.7 / 88.8 | 81.7 / 88.4 | 82.9 / 87.0 |
| asym 100/10 | 下 | 86.2 / 86.7 | 68.1 / 66.8 | 67.3 / 66.7 | 66.9 / 67.0 | 81.2 / 82.0 |
| asym 100/10 | 上 | 9.4 / 9.3 | 5.5 / 4.6 | 8.9 / 8.8 | 8.6 / 8.4 | 8.6 / 8.7 |
| loss 1% 60 ms | 下 | 5.5 / 8.4 | 1.6 / 7.4 | 7.1 / 6.0 | 1.6 / 6.9 | 1.7 / 8.9 |
| loss 1% 60 ms | 上 | 2.4 / 9.2 | 32.9 / 43.2 | 2.3 / 7.3 | 2.0 / 8.0 | 2.3 / 9.7 |
| police 20M/12MB | 下 | 22.3 / 20.5 | 21.4 / 19.0 | 21.4 / 19.5 | 20.8 / 18.8 | 21.2 / 19.3 |
| police 20M/12MB | 上 | 23.7 / 21.8 | 11.9 / 11.7 | 22.6 / 21.1 | 22.2 / 20.6 | 22.9 / 20.9 |

干净线路上传之所以能到 80 以上，是因为大部分数据被切到了中继：ftc2 base 上传中继了 220 MB，而 TCP 中继不发副本。限速条件的均值包含开头 12 MB 的突发。

重复测试（relay2/relay3/dbg5，单流，括号里是中继 MB）：
- ftc2 asym 下：66.1 (8)、64.3 (9)、66.3 (12)
- ftc2sa asym 下：82.4 (8)、81.4 (0)、70.8 (4，第 19–22 s 为 0)
- ftc2 police2 上：8.8 (0)、4.3 (10)、4.2 (10)
- ftc1 police2 上：3.6 (9)、3.6 (9)
- ftc2sa police2 下：15.8 (3)、4.5 (15)

### 4.2 关闭 latency-first（hop1/hop3/dbg4/dbg6；所有测试中继都是 0）

| 条件 | 方向 | ftc2h | ftc1h | ftc2sah |
|---|---|---|---|---|
| base | 下 | 80.3 | — | 82.9 |
| base | 上 | **43.0** | — | **85.7** |
| asym 100/10 | 下 | 81.7、83.3、83.2、83.2 | 84.1 | 70.9（与另一个实验室并行时）、81.4、81.5 |
| asym 100/10 | 上 | 4.4 | 8.4 | 8.6、8.6、8.6 |
| loss | 下 | 2.6 | — | 1.5、2.3 |
| loss | 上 | 32.2 | — | 2.0、2.7 |
| police 20M/12MB | 下 | 20.7 | — | 21.2 |
| police 20M/12MB | 上 | 11.8 | — | 22.9 |
| police2 20M/64KB | 下 | 14.8、15.1 | 15.5、15.4 | 14.9、15.5 |
| police2 20M/64KB | 上 | 8.7、8.7 | 15.9、15.7 | 16.0、15.9 |

### 4.3 内层 BBR（bbr1，单流，latency-first 开）

| 条件 | 方向 | ftc2 | ftc2s | ftc2sa |
|---|---|---|---|---|
| loss | 上 | 3.7（复测 47.3） | 3.0（复测 61.3） | 82.9 |
| loss | 下 | 78 | 79.3 | 81.7 |
| police2 | 上 | 4.4 | 4.2 | 17.5 |
| police2 | 下 | — | — | 16.7 |

BBR 对随机丢包起决定作用：下载从 1.6 升到 78–82。ftc2/ftc2s 上传在 3 和 61 之间跳，取决于这一次有没有切到中继。

### 4.4 其他

- PMTU 1300（pmtu1300）：udp 下载 78.6、上传 87.6；ftc2 下载 **0**、上传 83.5。
- 端口转发路径（`--via pf`，smoltcp 承载客户端一侧的 TCP）：干净线路也只有 32–37。100/10 上传第一秒之后掉到 0（上行队列丢了 959 个包）。ftc2 和 ftc2sa 没有差别。这是 smoltcp 栈本身的上限，与 FakeTCP 无关，但走端口转发的业务会先撞上它。

## 5. 协议改进（9cc499e9）

改动在 `easytier/src/socket/fake_tcp/`，只作用于打洞后的 FakeTCP socket：

- `faketcp_tx_copies_max_len`（flag 1001，默认 0，表示不限制）：载荷大于这个值的数据报只发一份。ACK、控制包、小交互包仍然按 `faketcp_tx_copies` 发多份。
- `faketcp_ack_every`（flag 1002，默认 1，即现状；范围 1–64）：每 N 个数据段才回一个裸 ACK。最多延迟 20 ms；本端发数据时会顺带确认，并把计数清零。

两个开关都只改发送端本地的行为，线上格式不变，对端不用升级，也不用协商。单元测试覆盖了副本尺寸判断，以及 ACK 合并、超时、顺带确认；Linux 构建和测试通过。

效果（Mbit/s；第一列是线上配置）：

| 场景 | ftc2 | 改进后 | 说明 |
|---|---|---|---|
| 干净 100 Mbit 上传，不走中继 | 43.0 | 85.7（ftc2sah） | 副本让上行减半 |
| 100/10 上传 | 4.4–5.5 | 8.6 | |
| 20 Mbit 限速上传 | 11.9 | 22.9 | |
| 20 Mbit 小桶限速上传，不走中继 | 8.7 | 16.0 | |
| 100/10 下载，latency-first 开 | 64–68 | 70.8–82.4（ftc2sa） | ack_every 让切换变少，但没有消除 |
| 1% 丢包上传，cubic | 32.2–32.9 | 2.0–2.7 | 失去副本保护 |
| 1% 丢包上传，内层 BBR | 3.7–47 | 82.9 | |

取舍：`max_len` 是在"带宽受限"和"随机丢包"之间做选择。线路以窄上行或限速为主时，开它收益是翻倍；以随机丢包为主时，保持现状，或者和端点 BBR 一起开。

## 6. 应用层方案（"曲线救国"）

方法：
- 网关一侧用 nginx 在 overlay IP 上提供一个 48 MB 文件（支持 Range）。
- 客户端分别用四种方式下载：
  - curl 单流（http1）；
  - curl `--limit-rate 1950K` 单流（http1p）。约 16 Mbit/s，比 20 Mbit 限速器低约 20%，overlay 头已经算进去；
  - aria2c 4 连接分块续传，`-x4 -s4 -k1M`（aria4）；
  - 同上，总速率限制 1950K（aria4p）。
- 每次最多 90 s。aria2 1.37.0 来自 Ubuntu 官方源。
- 线上路由（latency-first 开）。

| 变体 | 条件 | 方向 | http1 | http1p | aria4 | aria4p |
|---|---|---|---|---|---|---|
| ftc2 | police2 | 下 | 15.5 | 15.8 | 5.3（限速器丢了 4020 包） | 15.2 |
| ftc2 | police2 | 上 | 8.4 | 8.5 | 9.5 | 9.5 |
| ftc2 | loss | 下 | 1.7（90 s 未完成） | 2.0（未完成） | 5.6 | 6.9 |
| ftc2 | loss | 上 | 38.0 | 16.5 | 38.9 | 14.5 |
| ftc2sa | police2 | 下 | 15.8 | 15.9 | 5.6 | 13.7 |
| ftc2sa | police2 | 上 | 15.7 | 15.1 | 16.9 | 15.1 |
| ftc2sa | loss | 下 | 1.8（未完成） | 1.7（未完成） | 5.8 | 5.0 |
| ftc2sa | loss | 上 | 1.7（未完成） | 1.6（未完成） | 5.3 | 5.8 |

结论：

1. 限速器下，单流 Cubic 已经拿到 15.5–15.8（扣掉 overlay 头后，理论上限约 17.9），pacing 不再带来收益。不 pacing 的几条并行连接一起冲令牌桶，下载塌到 5.3。pacing 之后的并行只是追平单流。
2. 线上 ftc2 上传时，pacing 没有作用：副本让线上字节翻倍，16 Mbit 的 pacing 在线上就是 32 Mbit，仍然超过限速器。所以 pacing 速率必须按实测来定，并且把副本开销算进去。固定值（比如 Syncthing maxSendKbps 5000）在 20 Mbit 限速下浪费 75%，限速更低时又可能偏高。
3. 随机丢包下，4 连接分块并行比单流快 3–4 倍，并且能在 90 s 内传完；pacing 不起作用。
4. 三个工具的对比：
   - Syncthing 每对设备只有一条 TCP/TLS 连接，得不到并行的收益；它的价值在块级校验和断点续传。
   - Resilio 的分片并行在丢包线路上有收益。
   - croc 是单流加中继，和单条 HTTP 没有本质区别。
   - 三者都跑在 overlay 内层，所以第 1 节里的路由切换和副本问题对它们一样存在。

是否内置到 Giga Portal：

- **客户端核心里的 pacing/令牌桶：不建议。** 实测没有收益。它还需要知道限速器速率（要么让用户填，要么探测），要区分大流量和交互流量；做错了会伤害交互时延。
- **端点 BBR：建议，成本最低。** Linux 用 `sysctl net.ipv4.tcp_congestion_control=bbr`。Windows 11 / Server 2022 用 `netsh int tcp set supplemental template=internet congestionprovider=bbr2`：只影响新建连接，作用于 overlay 上的内层 TCP，需要管理员权限。Windows 上 BBR2 的表现需要先在 Windows Sandbox 里验证。
- **分块并行传输：先写成文档，之后再考虑内置。** 现在就能用：网关一侧任意一个支持 Range 的 HTTP 服务器绑定 overlay IP，客户端用 `aria2c -x4 -s4 -k1M --max-tries=0` 或 `rclone copy --multi-thread-streams 4`。内置一个传输助手属于产品功能（服务端、鉴权、UI、续传状态），大约是数周的工作量。

## 7. 上线

客户端和网关可以各自独立上线。旧版对端完全兼容；2.6.3 节点不认识这两个新 flag，不受影响。按收益排序：

1. **latency-first（配置，不改代码）。** 关掉之后，有直连时路由按跳数选择，直连（cost 1）总是优先于中继（cost 2）；没有直连时仍然回退到中继。
   - 网关：`gateway-server-windows` `LaunchSpec::build` 里的 `--latency-first true`。
   - 客户端：schema-3 profile 里的 latency-first。
   - 两端都要改：客户端决定上行走哪条路，网关决定下行走哪条路。
   - 上线前，可以先在一台受影响的客户端上确认确实发生了切换：大文件传输时运行 `easytier-cli route`，看到网关的 latency-first 下一跳变成 authority/VPS，或者 `easytier-cli peer` 里到 authority 的连接 tx 字节在快速增长。这一步只读，不改配置。
   - 如果要保留 latency-first（多网关选路需要），更好的做法是在核心里给它加迟滞：直连可用时，只有当中继在一段时间内持续低出一个明显的余量才切换。这是下一步的代码改动，本分支没有做。
2. **客户端 `--faketcp-tx-copies-max-len 400`**：放在 `proxy-client-windows` 里 `--faketcp-tx-copies 2` 的同一处。上行受限的用户上传翻倍。随机丢包线路上会失去上传的副本保护，建议和端点 BBR 一起推。需要用 2.7.1 + 9cc499e9 的核心重新构建 Windows 客户端。
3. **两端 `--faketcp-ack-every 8`**：保持 latency-first 不变时，它能减少窄上行下载时的切换（64–68 → 70–82）。关掉 latency-first 后，测不出额外收益。作为低风险的可选项。

网关目前 tx-copies 是 1，`max_len` 对它没有意义。

## 8. 风险与已知问题

- 实验室里 authority 和网关、客户端在同一个网桥上，走中继几乎不增加 RTT，所以切换很容易发生。线上中继是 VPS，绕行会增加 RTT，只有当直连的排队时延超过这段绕行时才会切换。上行缓冲大的家庭宽带（几百 ms 排队）很容易超过。切换之后，线上还要多受 VPS 带宽和 TCP-over-TCP 的影响，比实验室更差。
- 关掉 latency-first 之后，直连链路只要还活着，就不会因为时延变高而转去中继。latency-first 本来也不测丢包，所以对"直连质量差但没断"的情况，它原本也不是有效的保护。
- `max_len` 去掉了上传大包的副本：随机丢包线路上，cubic 上传从 32 掉到 2–3。
- `ack_every` 改变了 FakeTCP 裸 ACK 的节奏。严格 conntrack 下 INVALID 为 0，但真实运营商 DPI 没有测。如果出现问题，表现会是连接中断，把值改回 1 即可。
- 只做了 Linux 构建和单元测试。Windows（WinDivert）路径用的是同一份 `stack.rs` 逻辑，但没有在 Windows 上编译和实测，上线前需要在 Windows Sandbox 里跑一遍。
- 端口转发（smoltcp）路径有自己的 32–37 Mbit/s 上限，窄上行下上传会塌到 0。本改进不解决它。
- 实验室没有模拟真实 DPI、运营商 CGNAT 的行为差异，也没有模拟 Windows 发送队列（WinDivert 的有界队列满了时，副本会被静默丢弃）。
