"""
udpserver.py — UDP 可靠传输服务端（GBN 累计确认 + 接收缓存 + SACK 选择性确认）

协议阶段：
  握手: SYN → 验证 StudentID → SYN-ACK → 等待 ACK
  数据: 接收 DATA → 随机丢包模拟 → 顺序检查 → 乱序缓存 + SACK ACK → 批量交付
  挥手: 收到 FIN → ACK → 发送 FIN → 等待 ACK

多客户端：主线程 recvfrom 收包 → Queue 分发 → 每客户端独立 daemon 线程

用法: python udpserver.py [port] [drop_rate]
      port      监听端口，默认 9998
      drop_rate 丢包率 0.0~1.0，默认 0.3
"""

import socket
import struct
import threading
import queue
import random
import time
import logging
import sys


# ─────────────────────────── 常量定义 ───────────────────────────

# 协议报文类型
TYPE_SYN = 1  # 连接请求      client -> server
TYPE_SYN_ACK = 2  # 连接确认      server -> client
TYPE_ACK = 3  # 数据确认      server -> client
TYPE_DATA = 4  # 数据包        client -> server
TYPE_FIN = 5  # 连接终止      client -> server
TYPE_FIN_ACK = 6  # 终止确认      server -> client
TYPE_RST = 7  # 拒绝连接      server -> client

# StudentID 验证常量
XOR_KEY = 0x5A3C
STUDENT_LAST4 = 1404  # 学号后4位

# 报文格式（大端序）
# SYN:     Type(2B) + StudentID(2B) + SeqNum(4B) + Reserved(4B) = 12B   !HHII
# SYN_ACK: Type(2B) + AckNum(4B)                                 = 6B    !HI
# DATA:    Type(2B) + SeqNum(4B) + Length(2B) + Payload           = 8B+  !HIH
# ACK:     Type(2B) + AckNum(4B) + Timestamp_ms(8B) + NumBlocks(1B) + N×[Left(4B)+Right(4B)]
# FIN:     Type(2B) + SeqNum(4B)                                  = 6B    !HI
# FIN_ACK: Type(2B)                                               = 2B    !H
# RST:     Type(2B)                                               = 2B    !H

FMT_SYN = "!HHII"  # Type + StudentID + SeqNum（padding用）+ Reserved
FMT_SYN_ACK = "!HI"
FMT_DATA_HDR = "!HIH"  # Type + SeqNum + Length
FMT_FIN = "!HI"
FMT_FIN_ACK = "!H"
FMT_RST = "!H"

SIZE_SYN = struct.calcsize(FMT_SYN)  # 12
SIZE_SYN_ACK = struct.calcsize(FMT_SYN_ACK)  # 6
SIZE_DATA_HDR = struct.calcsize(FMT_DATA_HDR)  # 8
SIZE_FIN = struct.calcsize(FMT_FIN)  # 6

# SACK 格式（统一 ACK 格式：!HIQB 头部 + 可选 N×!II 块）
FMT_SACK_ACK_HDR = "!HIQB"       # Type + AckNum + ServerTime_ms + NumBlocks
SIZE_SACK_ACK_HDR = struct.calcsize(FMT_SACK_ACK_HDR)  # 15
FMT_SACK_BLOCK = "!II"            # LeftEdge + RightEdge
SIZE_SACK_BLOCK = struct.calcsize(FMT_SACK_BLOCK)  # 8


# ─────────────────────────── 日志配置 ───────────────────────────

class ThreadSafeStreamHandler(logging.StreamHandler):
    """线程安全的 StreamHandler，emit 时加锁防止多线程输出交错"""
    _lock = threading.Lock()

    def emit(self, record):
        with self._lock:
            super().emit(record)


def setup_logger(log_file: str = "server_udp_log.txt") -> logging.Logger:
    logger = logging.getLogger("UDPServer")
    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter(
        "%(asctime)s.%(msecs)03d [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )
    fh = logging.FileHandler(log_file, mode="a", encoding="utf-8")
    fh.setFormatter(fmt)
    fh.setLevel(logging.DEBUG)
    ch = ThreadSafeStreamHandler(sys.stdout)
    ch.setFormatter(fmt)
    ch.setLevel(logging.INFO)
    logger.addHandler(fh)
    logger.addHandler(ch)
    return logger


logger = setup_logger()


# ─────────────────────────── StudentID 验证 ───────────────────────────
def verify_student_id(received_value: int) -> tuple:
    """验证 StudentID 字段：received_value XOR 0x5A3C 应落在 0~9999
    返回 (is_valid, original_4digit_id)"""
    original = received_value ^ XOR_KEY
    return 0 <= original <= 9999, original


def compute_student_id_field() -> int:
    """计算要填入报文的 StudentID 字段值"""
    return STUDENT_LAST4 ^ XOR_KEY


# ─────────────────────────── 报文构造 ───────────────────────────
def build_syn_ack(ack_num: int) -> bytes:
    """构造 SYN-ACK 报文"""
    return struct.pack(FMT_SYN_ACK, TYPE_SYN_ACK, ack_num)


def build_fin_ack() -> bytes:
    """构造 FIN-ACK 报文"""
    return struct.pack(FMT_FIN_ACK, TYPE_FIN_ACK)


def build_fin(seq_num: int) -> bytes:
    """构造 FIN 报文（Server 主动关闭连接）"""
    return struct.pack(FMT_FIN, TYPE_FIN, seq_num)


def build_rst() -> bytes:
    """构造 RST 报文（拒绝连接）"""
    return struct.pack(FMT_RST, TYPE_RST)


def compute_sack_blocks(buffer: dict) -> list:
    """从接收缓冲区计算 SACK 块列表（TCP SACK 风格）

    缓冲区格式: {seq_num: length, ...}
    返回: [(left_edge, right_edge), ...]
    其中 right_edge 为 exclusive（最后一个字节 + 1）

    例: buffer = {140: 60, 240: 60} → [(140, 200), (240, 300)]
    """
    if not buffer:
        return []
    sorted_keys = sorted(buffer.keys())
    blocks = []
    left = sorted_keys[0]
    right = left + buffer[left]
    for i in range(1, len(sorted_keys)):
        seq = sorted_keys[i]
        length = buffer[seq]
        if seq == right:  # 与上一块连续，合并
            right = seq + length
        else:
            blocks.append((left, right))
            left = seq
            right = seq + length
    blocks.append((left, right))
    return blocks


def build_sack_ack(ack_num: int, sack_blocks: list) -> bytes:
    """构造 ACK 报文（统一格式：!HIQB 头部 + N×!II SACK 块）
    NumBlocks=0 时仅 15 字节头部，等效于纯累计确认"""
    server_time_ms = int(time.time() * 1000)
    num_blocks = len(sack_blocks) if sack_blocks else 0
    header = struct.pack(FMT_SACK_ACK_HDR, TYPE_ACK, ack_num, server_time_ms, num_blocks)
    for left, right in sack_blocks:
        header += struct.pack(FMT_SACK_BLOCK, left, right)
    return header


# ─────────────────────────── 客户端会话处理 ───────────────────────────
class ClientSession:
    """单个客户端的连接状态

    expected_seq:  期望接收的下一个字节序号（累积确认边界）
    received_count: 已成功接收确认的数据包数
    total_dropped:  模拟丢弃计数（真实丢包率 = dropped / (received + dropped)）
    """
    def __init__(self, addr: tuple, drop_rate: float):
        self.addr = addr
        self.drop_rate = drop_rate
        self.connected = False
        self.expected_seq = 0
        self.received_count = 0
        self.total_dropped = 0

    def should_drop(self) -> bool:
        return random.random() < self.drop_rate


def handle_client_session(pkt_queue: queue.Queue,
                          server_sock: socket.socket,
                          first_pkt: bytes,
                          client_addr: tuple,
                          drop_rate: float) -> None:
    """
    处理单个客户端的完整会话（在独立线程中运行）
    通过 pkt_queue 接收主循环转发的数据包，避免 socket recvfrom 竞争。

    现代 TCP 折中路线：
      GBN 累计确认框架 + SR 接收缓存 + SACK 选择性确认

    流程：
      SYN → SYN-ACK → ACK（三次握手）
      → DATA(s) + SACK ACK(s)（乱序缓存 + 批量交付）
      → FIN → ACK → FIN → ACK（四次挥手）
    """
    session = ClientSession(client_addr, drop_rate)
    receive_buffer = {}  # {seq_num: length} — 乱序到达的包缓存（现代 TCP SR 特性）
    client_id = f"{client_addr[0]}:{client_addr[1]}"

    # ── 步骤1：解析 SYN 报文 ──
    if len(first_pkt) < SIZE_SYN:
        logger.warning(f"[{client_id}] SYN 报文过短，忽略")
        return

    try:
        pkt_type, student_id_field, seq_num, _ = struct.unpack(FMT_SYN, first_pkt[:SIZE_SYN])
    except struct.error as e:
        logger.error(f"[{client_id}] 解析 SYN 失败: {e}")
        return

    if pkt_type != TYPE_SYN:
        logger.warning(f"[{client_id}] 期望 SYN(type=1)，收到 type={pkt_type}")
        return

    logger.info(f"[{client_id}] RECV SYN: StudentID_field=0x{student_id_field:04X}, SeqNum={seq_num}")

    # ── 步骤2：验证 StudentID ──
    is_valid, original_id = verify_student_id(student_id_field)
    if not is_valid:
        logger.error(
            f"[{client_id}] StudentID 验证失败！"
            f"field=0x{student_id_field:04X}, XOR结果={original_id}（超出0-9999范围）"
        )
        server_sock.sendto(build_rst(), client_addr)
        logger.info(f"[{client_id}] SEND RST（拒绝连接）")
        return

    logger.info(f"[{client_id}] StudentID 验证通过，原始学号后4位={original_id}")

    # ── 步骤3：回复 SYN-ACK ──
    ack_num = seq_num + 1
    server_sock.sendto(build_syn_ack(ack_num), client_addr)
    session.connected = True
    session.expected_seq = 0  # 数据序列号从0开始
    logger.info(f"[{client_id}] SEND SYN-ACK: AckNum={ack_num}")

    # ── 步骤4：等待客户端显式 ACK（三次握手第三步）──
    try:
        ack_data = pkt_queue.get(timeout=3.0)
        if len(ack_data) >= SIZE_SACK_ACK_HDR:
            ack_type, ack_num_rcv, _, _ = struct.unpack(FMT_SACK_ACK_HDR, ack_data[:SIZE_SACK_ACK_HDR])
            if ack_type == TYPE_ACK:
                logger.info(
                    f"[{client_id}] RECV ACK（三次握手第3步）: "
                    f"AckNum={ack_num_rcv}，握手完成"
                )
            else:
                logger.warning(
                    f"[{client_id}] 握手阶段期望 ACK(type=3)，收到 type={ack_type}"
                )
    except queue.Empty:
        logger.warning(
            f"[{client_id}] 等待握手 ACK 超时（3s），"
            f"仍进入数据传输阶段（ACK 可能因 UDP 丢失）"
        )

    # ── 步骤5：从队列接收数据包循环 ──
    # 主循环负责 recvfrom 并分发到各客户端的队列
    # 线程只从自己的队列读取，不直接操作 socket 接收

    while True:
        try:
            data = pkt_queue.get(timeout=5.0)  # 5秒无数据则认为会话结束

            if len(data) < 2:
                continue

            pkt_type_recv = struct.unpack("!H", data[:2])[0]

            # ── 收到 FIN ──
            if pkt_type_recv == TYPE_FIN:
                if len(data) >= SIZE_FIN:
                    _, fin_seq = struct.unpack(FMT_FIN, data[:SIZE_FIN])
                else:
                    fin_seq = 0

                logger.info(
                    f"[{client_id}] RECV FIN: SeqNum={fin_seq}，开始四次挥手"
                )

                # 第二次挥手：Server → Client，ACK（确认收到 FIN）
                ack_for_fin = build_sack_ack(fin_seq + 1, [])
                server_sock.sendto(ack_for_fin, client_addr)
                logger.info(
                    f"[{client_id}] SEND ACK（确认 FIN）: AckNum={fin_seq + 1}"
                )

                # 第三次挥手：Server → Client，FIN（Server 也请求关闭）
                server_fin_seq = session.expected_seq
                fin_pkt = build_fin(server_fin_seq)
                server_sock.sendto(fin_pkt, client_addr)
                logger.info(
                    f"[{client_id}] SEND FIN: SeqNum={server_fin_seq}"
                )

                # 第四次挥手：等待 Client → Server 的 ACK
                try:
                    ack_data = pkt_queue.get(timeout=2.0)
                    if len(ack_data) >= SIZE_SACK_ACK_HDR:
                        ack_type, ack_num_rcv, _, _ = struct.unpack(
                            FMT_SACK_ACK_HDR, ack_data[:SIZE_SACK_ACK_HDR]
                        )
                        if ack_type == TYPE_ACK:
                            logger.info(
                                f"[{client_id}] RECV ACK（确认 FIN）: "
                                f"AckNum={ack_num_rcv}，四次挥手完成"
                            )
                except queue.Empty:
                    logger.info(
                        f"[{client_id}] 等待最终 ACK 超时（2s），"
                        f"仍视为会话正常结束"
                    )
                break

            # ── 收到 DATA ──
            elif pkt_type_recv == TYPE_DATA:
                if len(data) < SIZE_DATA_HDR:
                    logger.warning(f"[{client_id}] DATA 报文过短，丢弃")
                    continue

                _, seq_num, length = struct.unpack(FMT_DATA_HDR, data[:SIZE_DATA_HDR])
                payload = data[SIZE_DATA_HDR: SIZE_DATA_HDR + length]

                # ── 随机丢包模拟 ──
                if session.should_drop():
                    session.total_dropped += 1
                    logger.info(
                        f"[{client_id}] [模拟丢包] DATA SeqNum={seq_num} "
                        f"Length={length} -- 故意不响应"
                    )
                    continue  # 不发 ACK，客户端会超时/快速重传

                # ── 顺序检查 + 接收缓存（现代 TCP 折中：GBN 累计确认 + SR 缓存）──
                if seq_num == session.expected_seq:
                    # 期望包到达：接收并推进窗口
                    session.expected_seq += length
                    session.received_count += 1
                    logger.info(
                        f"[{client_id}] RECV DATA #{session.received_count}: "
                        f"SeqNum={seq_num}, Length={length}, "
                        f"Data={payload.decode('utf-8', errors='replace')!r}"
                    )

                    # 从缓冲区连续交付（SR 特性：填补缺口后批量交付）
                    cons_delivered = 0
                    while session.expected_seq in receive_buffer:
                        buf_len = receive_buffer.pop(session.expected_seq)
                        session.expected_seq += buf_len
                        session.received_count += 1
                        cons_delivered += 1
                    if cons_delivered > 0:
                        logger.info(
                            f"[{client_id}] 从缓冲区连续交付 {cons_delivered} 个包，"
                            f"expected_seq→{session.expected_seq}"
                        )

                    # 发送 ACK + SACK（告知缓冲区剩余断点范围）
                    sack_blocks = compute_sack_blocks(receive_buffer)
                    ack_pkt = build_sack_ack(session.expected_seq, sack_blocks)
                    server_sock.sendto(ack_pkt, client_addr)
                    sack_info = ""
                    if sack_blocks:
                        sack_info = "，SACK=" + ", ".join(
                            f"[{l},{r})" for l, r in sack_blocks
                        )
                    logger.info(
                        f"[{client_id}] SEND ACK: AckNum={session.expected_seq}"
                        f"（累积确认到字节 {session.expected_seq}）{sack_info}"
                    )

                elif seq_num > session.expected_seq:
                    # 乱序包：不丢弃，放入接收缓冲区（SR 核心特性）
                    receive_buffer[seq_num] = length
                    sack_blocks = compute_sack_blocks(receive_buffer)
                    ack_pkt = build_sack_ack(session.expected_seq, sack_blocks)
                    server_sock.sendto(ack_pkt, client_addr)
                    sack_info = ", ".join(f"[{l},{r})" for l, r in sack_blocks)
                    logger.info(
                        f"[{client_id}] 乱序包 SeqNum={seq_num} (期望={session.expected_seq})，"
                        f"已缓存（缓冲区 {len(receive_buffer)} 个包），"
                        f"SEND SACK ACK: AckNum={session.expected_seq}, SACK={sack_info}"
                    )

                else:
                    # seq_num < expected_seq：重复包（已确认过），发送当前状态 ACK+SACK
                    sack_blocks = compute_sack_blocks(receive_buffer)
                    ack_pkt = build_sack_ack(session.expected_seq, sack_blocks)
                    server_sock.sendto(ack_pkt, client_addr)
                    logger.info(
                        f"[{client_id}] 重复包 SeqNum={seq_num}（已确认），"
                        f"重发 ACK={session.expected_seq}"
                    )

        except queue.Empty:
            logger.info(f"[{client_id}] 队列等待超时（5s），认为会话已结束")
            break
        except Exception as e:
            logger.exception(f"[{client_id}] 接收异常: {e}")
            break

    logger.info(
        f"[{client_id}] 会话统计：共接收 {session.received_count} 个数据包，"
        f"模拟丢弃 {session.total_dropped} 个"
    )


# ─────────────────────────── 主函数 ───────────────────────────
def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9998
    drop_rate = float(sys.argv[2]) if len(sys.argv) > 2 else 0.3  # 默认30%丢包率

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_sock.bind(("0.0.0.0", port))
    logger.info(f"UDP Server 启动，监听端口 {port}，模拟丢包率 {drop_rate * 100:.0f}%")

    # 主循环：使用队列分发机制避免 socket recvfrom 竞争
    # 主线程负责 recvfrom 收包 → 按 addr 分发给各客户端的队列
    # 客户端线程从自己的队列读取，不直接操作 socket 接收

    client_queues = {}  # addr -> queue.Queue

    while True:
        try:
            data, addr = server_sock.recvfrom(4096)
            if len(data) < 2:
                continue

            # 检查是否属于已有客户端会话
            if addr in client_queues:
                client_queues[addr].put(data)
                continue

            pkt_type = struct.unpack("!H", data[:2])[0]

            # 新 SYN → 建立会话
            if pkt_type == TYPE_SYN:
                logger.info(f"收到来自 {addr} 的新连接请求")
                pkt_queue = queue.Queue()
                client_queues[addr] = pkt_queue
                t = threading.Thread(
                    target=handle_client_session,
                    args=(pkt_queue, server_sock, data, addr, drop_rate),
                    daemon=True
                )
                t.start()
            # 非 SYN 且无对应会话 → 忽略

        except KeyboardInterrupt:
            logger.info("服务器收到 Ctrl+C，退出")
            break
        except Exception as e:
            logger.exception(f"主循环异常: {e}")

    server_sock.close()


if __name__ == "__main__":
    main()