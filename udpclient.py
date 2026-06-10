"""
udpclient.py — UDP 可靠传输客户端（GBN 窗口 + SACK 选择性重传）

协议流程：
  握手: SYN → SYN-ACK → ACK（三次握手，含 StudentID）
  数据: 窗口填满发包 → 解析 SACK ACK → 累积确认滑动窗口 → 快速重传/超时重传
  挥手: FIN → ACK → FIN → ACK（四次挥手）

用法: python udpclient.py <serverIP> <serverPort>
      serverIP   服务器 IP（必填）
      serverPort 服务器端口（必填）
"""

import socket
import struct
import time
import random
import threading
import logging
import sys

try:
    import pandas as pd
except ImportError:
    print("请先安装 pandas: pip install pandas")
    sys.exit(1)

# ═════════════════════════ 协议常量 ═════════════════════════
TYPE_SYN = 1      # 连接请求   client → server
TYPE_SYN_ACK = 2  # 连接确认   server → client
TYPE_ACK = 3      # 确认报文   双向
TYPE_DATA = 4     # 数据报文   client → server
TYPE_FIN = 5      # 连接终止   双向
TYPE_FIN_ACK = 6  # 终止确认   server → client（保留兼容）
TYPE_RST = 7      # 拒绝连接   server → client

XOR_KEY = 0x5A3C
STUDENT_LAST4 = 1404

# 发送窗口（字节级窗口，非包级窗口）
WINDOW_SIZE = 400   # 窗口最大字节数
PKT_MIN_SIZE = 40   # 每包数据下限
PKT_MAX_SIZE = 80   # 每包数据上限
TOTAL_PACKETS = 30  # 数据包总数

# RTT 自适应超时参数（TCP EWMA 公式，教材 P155）
INITIAL_TIMEOUT = 0.3  # 初始超时 300ms
ALPHA = 0.125          # EstimatedRTT 平滑系数
BETA = 0.25            # DevRTT 平滑系数

# 报文格式（大端序）
FMT_SYN = "!HHII"          # SYN:      Type + StudentID + SeqNum + Reserved
FMT_SYN_ACK = "!HI"        # SYN-ACK:  Type + AckNum
FMT_DATA_HDR = "!HIH"      # DATA:     Type + SeqNum + Length  (+ Payload)
FMT_FIN = "!HI"            # FIN:      Type + SeqNum
FMT_FIN_ACK = "!H"         # FIN-ACK:  Type

SIZE_SYN_ACK = struct.calcsize(FMT_SYN_ACK)  # 6
SIZE_FIN = struct.calcsize(FMT_FIN)          # 6
SIZE_FIN_ACK = struct.calcsize(FMT_FIN_ACK)  # 2

# 统一 ACK 格式（!HIQB 头部 + 可选 N×!II SACK 块）
FMT_SACK_ACK_HDR = "!HIQB"
SIZE_SACK_ACK_HDR = struct.calcsize(FMT_SACK_ACK_HDR)  # 15
FMT_SACK_BLOCK = "!II"
SIZE_SACK_BLOCK = struct.calcsize(FMT_SACK_BLOCK)       # 8


# ─────────────────────────── 日志 ───────────────────────────
def setup_logger(log_file: str = "run_log.txt") -> logging.Logger:
    logger = logging.getLogger("UDPClient")
    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter(
        "%(asctime)s.%(msecs)03d [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )
    fh = logging.FileHandler(log_file, mode="w", encoding="utf-8")
    fh.setFormatter(fmt)
    fh.setLevel(logging.DEBUG)
    ch = logging.StreamHandler(sys.stdout)
    ch.setFormatter(fmt)
    ch.setLevel(logging.INFO)
    logger.addHandler(fh)
    logger.addHandler(ch)
    return logger


logger = setup_logger()


# ─────────────────────────── 报文构造 ───────────────────────────
def build_syn(seq_num: int = 0) -> bytes:
    """构造 SYN 报文，含 StudentID 字段"""
    student_id_field = STUDENT_LAST4 ^ XOR_KEY
    return struct.pack(FMT_SYN, TYPE_SYN, student_id_field, seq_num, 0)


def build_data(seq_num: int, payload: bytes) -> bytes:
    """构造 DATA 报文"""
    header = struct.pack(FMT_DATA_HDR, TYPE_DATA, seq_num, len(payload))
    return header + payload


def build_fin(seq_num: int) -> bytes:
    """构造 FIN 报文"""
    return struct.pack(FMT_FIN, TYPE_FIN, seq_num)


def build_sack_ack(ack_num: int, sack_blocks: list = None) -> bytes:
    """构造 ACK 报文（统一格式：!HIQB + N×!II；NumBlocks=0 等效于纯累计确认）"""
    if sack_blocks is None:
        sack_blocks = []
    ts_ms = int(time.time() * 1000)
    pkt = struct.pack(FMT_SACK_ACK_HDR, TYPE_ACK, ack_num, ts_ms, len(sack_blocks))
    for left, right in sack_blocks:
        pkt += struct.pack(FMT_SACK_BLOCK, left, right)
    return pkt


# ─────────────────────────── RTT 自适应超时 ───────────────────────────
class RTTEstimator:
    """RTT 自适应超时估算器（TCP EWMA 公式，教材 P155）

    EstimatedRTT  = (1-α)·EstRTT + α·SampleRTT          α=0.125
    DevRTT         = (1-β)·DevRTT + β·|SampleRTT - EstRTT|  β=0.25
    TimeoutInterval = EstimatedRTT + 4·DevRTT            下限 100ms

    样本来源：SACK 确认的 RTT + 累积 ACK 确认的 RTT（去重）
    """
    def __init__(self, initial_rtt: float = 0.3):
        self.estimated_rtt = initial_rtt
        self.dev_rtt = initial_rtt / 2
        self.timeout = initial_rtt
        self.samples: list[float] = []  # 所有 RTT 样本（秒），最终导出到 pandas

    def update(self, sample_rtt: float) -> None:
        self.samples.append(sample_rtt)
        self.estimated_rtt = (1 - ALPHA) * self.estimated_rtt + ALPHA * sample_rtt
        self.dev_rtt = (1 - BETA) * self.dev_rtt + BETA * abs(sample_rtt - self.estimated_rtt)
        self.timeout = self.estimated_rtt + 4 * self.dev_rtt
        logger.debug(
            f"RTT 更新: sample={sample_rtt * 1000:.1f}ms, "
            f"estimated={self.estimated_rtt * 1000:.1f}ms, "
            f"timeout={self.timeout * 1000:.1f}ms"
        )

    def get_timeout(self) -> float:
        return max(self.timeout, 0.1)


# ─────────────────────────── 数据包描述 ───────────────────────────
class PacketInfo:
    """单个数据包的元信息

    pkt_id    : 包编号 (1-based)
    seq_start : 数据在流中的起始字节偏移
    seq_end   : 数据在流中的结束字节偏移 (inclusive)
    next_seq  : 下一包的起始字节 (= seq_start + length)
    acked     : 已被累积 ACK 确认
    sack_acked: 已被 SACK 选择性确认（Server 已缓存，无需重传）
    """
    def __init__(self, pkt_id: int, seq_start: int, payload: bytes):
        self.pkt_id = pkt_id
        self.seq_start = seq_start
        self.seq_end = seq_start + len(payload) - 1
        self.payload = payload
        self.raw = build_data(seq_start, payload)
        self.send_time: float | None = None
        self.acked = False
        self.sack_acked = False

    @property
    def length(self) -> int:
        return len(self.payload)

    @property
    def next_seq(self) -> int:
        return self.seq_start + self.length


# ─────────────────────────── GBN 发送引擎 ───────────────────────────
class GBNSender:
    """可靠传输发送方（GBN 窗口 + SACK 选择性重传）

    窗口模型：字节级窗口 400B（非包级窗口），窗口内容纳 5~10 个包
    确认机制：
      - 累积 ACK：AckNum = Server 已连续接收的字节数 → 滑动窗口
      - SACK 块：  标记已被 Server 缓存的乱序包 → 超时时跳过这些包
    重传策略：
      - 快速重传：3 dup ACK → 立即重传 base 包
      - 超时重传：选择性重传窗口内未被 ACK/SACK 覆盖的包
    """
    def __init__(self, sock: socket.socket, server_addr: tuple,
                 total_pkts: int, rtt_estimator: RTTEstimator):
        self.sock = sock
        self.server_addr = server_addr
        self.rtt_est = rtt_estimator
        self.total_pkts = total_pkts

        self.packets = self._generate_packets(total_pkts)

        # GBN 窗口状态
        self.base = 0           # 窗口左边界（包索引）
        self.next_send = 0      # 下一个待发包索引
        self.lock = threading.Lock()

        # 快速重传（3 dup ACK）
        self.dup_ack_count = 0
        self.last_ack_num = -1
        self.fast_retransmit_count = 0

        # SACK 去重
        self.sack_rtt_recorded: set[int] = set()  # 已计入 RTT 样本的包索引
        self.sack_ack_count = 0

        # 统计
        self.send_count = 0
        self.rtt_list: list[float] = []

    def _generate_packets(self, total: int) -> list:
        """生成所有待发送数据包（随机内容，随机长度40-80字节）"""
        pkts = []
        seq = 0
        rng = random.Random(42)  # 固定种子，便于复现

        for i in range(1, total + 1):
            size = rng.randint(PKT_MIN_SIZE, PKT_MAX_SIZE)
            # 生成随机可打印 ASCII 内容
            content = ''.join(
                rng.choice('abcdefghijklmnopqrstuvwxyz0123456789 ')
                for _ in range(size)
            ).encode('ascii')
            pkts.append(PacketInfo(i, seq, content))
            seq += size

        logger.info(f"生成 {total} 个数据包，总字节数={seq}")
        return pkts

    def _window_bytes_in_flight(self) -> int:
        """计算当前在途字节数"""
        if self.next_send <= self.base:
            return 0
        return sum(
            self.packets[i].length
            for i in range(self.base, self.next_send)
        )

    def _can_send_next(self) -> bool:
        """检查是否可以发送下一个包（窗口未满）"""
        if self.next_send >= self.total_pkts:
            return False
        next_pkt_len = self.packets[self.next_send].length
        return (self._window_bytes_in_flight() + next_pkt_len) <= WINDOW_SIZE

    def send_packet(self, idx: int) -> None:
        """发送指定索引的包"""
        pkt = self.packets[idx]
        pkt.send_time = time.time()
        self.sock.sendto(pkt.raw, self.server_addr)
        self.send_count += 1
        logger.info(
            f"SEND 第{pkt.pkt_id}个（第{pkt.seq_start}~{pkt.seq_end}字节）"
            f"client端已经发送，Length={pkt.length}"
        )
        print(f"第{pkt.pkt_id}个（第{pkt.seq_start}~{pkt.seq_end}字节）client端已经发送")

    def retransmit_window(self) -> None:
        """选择性重传（现代 TCP 折中路线）

        GBN 累计确认框架 + SR 选择性重传：
        - 跳过已被 SACK 选择性确认的包（Server 已缓存，无需重传）
        - 跳过已被累积 ACK 确认的包
        - 仅重传真正丢失的包 → SR 效率
        """
        with self.lock:
            skipped = 0
            for i in range(self.base, self.next_send):
                pkt = self.packets[i]
                if pkt.acked or pkt.sack_acked:
                    skipped += 1
                    continue  # 已确认/SACK-ack，无需重传（SR 效率）
                pkt.send_time = time.time()
                self.sock.sendto(pkt.raw, self.server_addr)
                self.send_count += 1
                logger.info(
                    f"重传第{pkt.pkt_id}个（第{pkt.seq_start}~{pkt.seq_end}字节）数据包"
                )
                print(f"重传第{pkt.pkt_id}个（第{pkt.seq_start}~{pkt.seq_end}字节）数据包")
            if skipped > 0:
                logger.info(
                    f"跳过 {skipped} 个已确认/SACK-ack 的包（SR 效率：避免不必要的重传）"
                )

    def run(self) -> None:
        """
        GBN 主发送循环（含快速重传）

        算法：
          1. 尽量填满窗口发包
          2. 设置超时等待 ACK
          3. 收到新 ACK -> 滑动窗口 -> 继续发
          4. 收到 3 个重复 ACK -> 快速重传 base 包（不等超时）
          5. 超时 -> GBN 重传窗口内全部未确认包
        """
        self.sock.settimeout(self.rtt_est.get_timeout())

        while self.base < self.total_pkts:
            # ── 填充发送窗口 ──
            while self._can_send_next():
                self.send_packet(self.next_send)
                self.next_send += 1

            # 若窗口已全部发出，等待 ACK
            if self.base >= self.next_send:
                break

            # ── 等待 ACK ──
            self.sock.settimeout(self.rtt_est.get_timeout())
            timer_start = time.time()

            try:
                raw, addr = self.sock.recvfrom(4096)
                recv_time = time.time()

                if len(raw) < 2:
                    continue

                pkt_type = struct.unpack("!H", raw[:2])[0]

                if pkt_type == TYPE_ACK and len(raw) >= SIZE_SACK_ACK_HDR:
                    # ── 解析 ACK（统一格式：!HIQB + N×!II）──
                    sack_blocks = []
                    _, ack_num, server_time_ms, num_blocks = \
                        struct.unpack(FMT_SACK_ACK_HDR, raw[:SIZE_SACK_ACK_HDR])
                    expected_len = SIZE_SACK_ACK_HDR + num_blocks * SIZE_SACK_BLOCK
                    if len(raw) >= expected_len and num_blocks > 0:
                        for i in range(num_blocks):
                            offset = SIZE_SACK_ACK_HDR + i * SIZE_SACK_BLOCK
                            left, right = struct.unpack(
                                FMT_SACK_BLOCK, raw[offset:offset + SIZE_SACK_BLOCK]
                            )
                            sack_blocks.append((left, right))

                    server_hms = _ms_to_hms(server_time_ms)

                    # ── 处理 SACK 块：标记选择性确认的包（SR 特性）──
                    for left, right in sack_blocks:
                        for i in range(self.base, self.next_send):
                            pkt = self.packets[i]
                            if not pkt.acked and not pkt.sack_acked:
                                # 检查包是否完全落在 SACK 块范围内
                                if left <= pkt.seq_start and pkt.next_seq <= right:
                                    pkt.sack_acked = True
                                    self.sack_ack_count += 1
                                    # 仅记录一次 RTT（避免同一包多次 SACK 导致重复）
                                    if i not in self.sack_rtt_recorded:
                                        rtt_sample = recv_time - pkt.send_time
                                        self.rtt_est.update(rtt_sample)
                                        self.rtt_list.append(rtt_sample * 1000)
                                        self.sack_rtt_recorded.add(i)
                                        logger.info(
                                            f"RECV SACK for 第{pkt.pkt_id}个"
                                            f"（第{pkt.seq_start}~{pkt.seq_end}字节）"
                                            f"server端已缓存（选择性确认），RTT={rtt_sample * 1000:.2f}ms"
                                        )
                                        print(
                                            f"第{pkt.pkt_id}个（第{pkt.seq_start}~{pkt.seq_end}字节）"
                                            f"server端已缓存（选择性确认），RTT是{rtt_sample * 1000:.2f}ms"
                                        )

                    # ── 处理累积 ACK ──
                    # ack_num 表示服务器期望接收的下一个字节序号
                    new_base = self.base
                    while new_base < self.total_pkts and \
                            self.packets[new_base].next_seq <= ack_num:
                        new_base += 1

                    if new_base > self.base:
                        # 窗口滑动 → 新 ACK，重置快速重传状态
                        self.dup_ack_count = 0
                        self.last_ack_num = -1

                        for i in range(self.base, new_base):
                            pkt = self.packets[i]
                            if not pkt.acked:
                                rtt_ms = (recv_time - pkt.send_time) * 1000
                                # 记录 RTT（若尚未通过 SACK 记录）
                                if i not in self.sack_rtt_recorded:
                                    self.rtt_est.update(rtt_ms / 1000.0)
                                    self.rtt_list.append(rtt_ms)
                                    self.sack_rtt_recorded.add(i)
                                pkt.acked = True
                                logger.info(
                                    f"RECV ACK for 第{pkt.pkt_id}个"
                                    f"（第{pkt.seq_start}~{pkt.seq_end}字节）"
                                    f"server端已经收到（累积确认），"
                                    f"server时间={server_hms}, RTT={rtt_ms:.2f}ms"
                                )
                                print(
                                    f"第{pkt.pkt_id}个（第{pkt.seq_start}~{pkt.seq_end}字节）"
                                    f"server端已经收到，RTT是{rtt_ms:.2f}ms"
                                )
                        self.base = new_base

                    elif ack_num == self.last_ack_num:
                        # ── 重复 ACK：可能丢包，触发快速重传 ──
                        self.dup_ack_count += 1
                        logger.info(
                            f"重复ACK #{self.dup_ack_count}: AckNum={ack_num}，"
                            f"base包=第{self.packets[self.base].pkt_id}个"
                        )
                        if self.dup_ack_count >= 3:
                            # 快速重传：只重传 base 处丢失的包，不等超时
                            pkt = self.packets[self.base]
                            pkt.send_time = time.time()
                            self.sock.sendto(pkt.raw, self.server_addr)
                            self.send_count += 1
                            self.fast_retransmit_count += 1
                            logger.info(
                                f"【快速重传】第{pkt.pkt_id}个"
                                f"（第{pkt.seq_start}~{pkt.seq_end}字节）"
                                f"数据包（收到{self.dup_ack_count}个重复ACK）"
                            )
                            print(
                                f"快速重传第{pkt.pkt_id}个"
                                f"（第{pkt.seq_start}~{pkt.seq_end}字节）"
                                f"数据包（收到{self.dup_ack_count}个重复ACK）"
                            )
                            self.dup_ack_count = 0  # 重置，等待新ACK
                    else:
                        # 不同的 ACK 号但未推进 base（新ACK指向更后面）
                        self.last_ack_num = ack_num
                        self.dup_ack_count = 1

                elif pkt_type == TYPE_RST:
                    logger.error("收到 RST，服务器拒绝连接，退出")
                    sys.exit(1)

            except socket.timeout:
                elapsed = (time.time() - timer_start) * 1000
                logger.warning(
                    f"超时（{elapsed:.0f}ms > {self.rtt_est.get_timeout() * 1000:.0f}ms），"
                    f"重传窗口[{self.base}~{self.next_send - 1}]"
                )
                self.retransmit_window()

        logger.info(f"所有 {self.total_pkts} 个数据包已全部确认")

    def print_summary(self) -> None:
        """使用 pandas 输出汇总统计（RTT 分布 + 丢包率/重传统计）"""
        actual_sent = self.send_count
        target = self.total_pkts

        if not self.rtt_list:
            print("无 RTT 样本可统计")
            return

        series = pd.Series(self.rtt_list, name="RTT(ms)")
        # 发送效率 = 目标包数 ÷ 实际发送次数（越高越好，含重传导致分母增大）
        efficiency = target / actual_sent if actual_sent > 0 else 0.0

        print("\n" + "=" * 50)
        print("【汇总统计】")
        print(f"目标数据包数:   {target}")
        print(f"实际发送次数:   {actual_sent}（含重传）")
        timeout_retrans = actual_sent - target - self.fast_retransmit_count
        print(f"其中超时重传:   {timeout_retrans} 次")
        print(f"其中快速重传:   {self.fast_retransmit_count} 次")
        print(f"SACK 选择确认:  {self.sack_ack_count} 个（被接收方缓存，跳过不必要重传）")
        loss_rate = (1 - efficiency) * 100
        print(f"发送成功率:     {efficiency * 100:.2f}%  （{target}÷{actual_sent}）")
        print(f"丢包率:         {loss_rate:.2f}%  （重传{actual_sent - target}次÷实际发送{actual_sent}次）")
        print(f"最大 RTT:       {series.max():.2f} ms")
        print(f"最小 RTT:       {series.min():.2f} ms")
        print(f"平均 RTT:       {series.mean():.2f} ms")
        print(f"RTT 标准差:     {series.std():.2f} ms")
        print("=" * 50)

        logger.info(
            f"[汇总] 发送成功率={efficiency * 100:.2f}%, "
            f"丢包率={loss_rate:.2f}%, "
            f"MaxRTT={series.max():.2f}ms, MinRTT={series.min():.2f}ms, "
            f"AvgRTT={series.mean():.2f}ms, StdRTT={series.std():.2f}ms, "
            f"SACK确认={self.sack_ack_count}个"
        )


def _ms_to_hms(ms: int) -> str:
    """毫秒时间戳 → hh-mm-ss（日志中显示 Server 系统时间）"""
    t = time.localtime(ms / 1000)
    return f"{t.tm_hour:02d}-{t.tm_min:02d}-{t.tm_sec:02d}"


# ─────────────────────────── 三次握手 ───────────────────────────
def do_handshake(sock: socket.socket, server_addr: tuple) -> bool:
    """TCP 三次握手：SYN → SYN-ACK → ACK（显式确认）
    返回 True 表示握手成功，False 表示被 RST 拒绝或超时"""
    syn_pkt = build_syn(seq_num=0)
    max_retries = 5

    for attempt in range(1, max_retries + 1):
        # Step 1: Client → Server  SYN
        sock.sendto(syn_pkt, server_addr)
        logger.info(
            f"SEND SYN（第{attempt}次）: "
            f"StudentID_field=0x{STUDENT_LAST4 ^ XOR_KEY:04X}"
        )

        sock.settimeout(2.0)
        try:
            raw, addr = sock.recvfrom(4096)
            if len(raw) < 2:
                continue

            pkt_type = struct.unpack("!H", raw[:2])[0]

            # Step 2: Server → Client  SYN-ACK
            if pkt_type == TYPE_SYN_ACK and len(raw) >= SIZE_SYN_ACK:
                _, ack_num = struct.unpack(FMT_SYN_ACK, raw[:SIZE_SYN_ACK])
                logger.info(f"RECV SYN-ACK: AckNum={ack_num}")

                # Step 3: Client → Server  ACK
                ack_pkt = build_sack_ack(ack_num)
                sock.sendto(ack_pkt, server_addr)
                logger.info(f"SEND ACK（三次握手第3步）: AckNum={ack_num}，握手完成")
                return True

            elif pkt_type == TYPE_RST:
                logger.error("RECV RST：StudentID 验证失败，服务器拒绝连接")
                return False

        except socket.timeout:
            logger.warning(f"SYN 超时（第{attempt}次），重试...")

    logger.error(f"握手失败：{max_retries} 次尝试均未收到 SYN-ACK")
    return False


def do_teardown(sock: socket.socket, server_addr: tuple, seq_num: int) -> None:
    """TCP 四次挥手：FIN → ACK → FIN → ACK，超时重试最多 3 次"""
    fin_pkt = build_fin(seq_num)
    max_retries = 3

    for attempt in range(1, max_retries + 1):
        # Step 1: Client → Server  FIN
        sock.sendto(fin_pkt, server_addr)
        logger.info(f"SEND FIN（第{attempt}次）: SeqNum={seq_num}")

        # Step 2: Server → Client  ACK（确认收到 FIN）
        sock.settimeout(2.0)
        try:
            raw, _ = sock.recvfrom(4096)
            if len(raw) >= SIZE_SACK_ACK_HDR:
                pkt_type, ack_num, _, _ = struct.unpack(FMT_SACK_ACK_HDR, raw[:SIZE_SACK_ACK_HDR])
                if pkt_type == TYPE_ACK:
                    logger.info(f"RECV ACK（确认 FIN）: AckNum={ack_num}")
                else:
                    logger.warning(f"等待 FIN 的 ACK，收到 type={pkt_type}，重试挥手...")
                    continue
            elif len(raw) >= SIZE_FIN_ACK:
                # 向后兼容旧版 FIN-ACK（Type=6）
                pkt_type = struct.unpack("!H", raw[:2])[0]
                if pkt_type == TYPE_FIN_ACK:
                    logger.info("RECV FIN-ACK（旧版兼容），连接关闭")
                    return
        except socket.timeout:
            logger.warning(f"等待 FIN 的 ACK 超时（第{attempt}次），重试挥手...")
            continue

        # Step 3: Server → Client  FIN（Server 主动关闭）
        sock.settimeout(2.0)
        try:
            raw, _ = sock.recvfrom(4096)
            if len(raw) >= SIZE_FIN:
                pkt_type = struct.unpack("!H", raw[:2])[0]
                if pkt_type == TYPE_FIN:
                    _, fin_seq = struct.unpack(FMT_FIN, raw[:SIZE_FIN])
                    logger.info(f"RECV FIN: SeqNum={fin_seq}")

                    # Step 4: Client → Server  ACK（最终确认）
                    ack_pkt = build_sack_ack(fin_seq + 1)
                    sock.sendto(ack_pkt, server_addr)
                    logger.info(
                        f"SEND ACK（确认 FIN）: AckNum={fin_seq + 1}，"
                        f"四次挥手完成，连接正常关闭"
                    )
                    return
        except socket.timeout:
            logger.warning(f"等待 FIN 超时（第{attempt}次），重试挥手...")
            continue

    logger.warning("挥手失败（超过最大重试次数），强制关闭")


# ─────────────────────────── 主函数 ───────────────────────────
def main():
    if len(sys.argv) < 3:
        print("用法: python udpclient.py <serverIP> <serverPort>")
        print("示例: python udpclient.py 192.168.56.101 9998")
        sys.exit(1)

    server_ip = sys.argv[1]
    server_port = int(sys.argv[2])
    server_addr = (server_ip, server_port)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    try:
        # 1. 三次握手
        if not do_handshake(sock, server_addr):
            logger.error("握手失败，程序退出")
            sys.exit(1)

        # 2. GBN + SACK 数据传输
        rtt_est = RTTEstimator(INITIAL_TIMEOUT)
        sender = GBNSender(sock, server_addr, TOTAL_PACKETS, rtt_est)
        sender.run()

        # 3. 四次挥手
        total_bytes = sum(p.length for p in sender.packets)
        do_teardown(sock, server_addr, total_bytes)

        # 4. pandas 汇总统计
        sender.print_summary()

    except KeyboardInterrupt:
        logger.info("收到 Ctrl+C，客户端退出")
    except Exception as e:
        logger.exception(f"客户端异常: {e}")
    finally:
        sock.close()
        logger.info("客户端套接字已关闭")


if __name__ == "__main__":
    main()