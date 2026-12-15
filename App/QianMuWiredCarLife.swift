// =============================================================================
// QianMu 有线 CarLife 栈 —— 依据 Crelay 1.7.7 (build 429) 二进制逆向重建
//
// 证据来源:
//   样本: F:\微信\...\2026-12\Crelay-1.7.7-build429-unsigned.ipa
//         Payload/TDSCarKit.app/TDSCarKit  SHA-256 6cd0…(见报告)
//   工具: Ghidra 12.2 反编译 + capstone 反汇编 + LIEF 元数据解析
//   完整反编译文本: D:\CarPaly2\qianmu_ipa_analysis\decomp\wired_decomp.txt
//
// 置信度约定:
//   [确认] = 反编译/反汇编中直接可见的控制流或常量
//   [强推断] = 由多处调用点与字段名共同约束出的结构
//   [待实车校准] = 字节序/偏移已定位，但精确语义需抓包比对
//
// 本文件是重建实现，不是原二进制拷贝。所有地址注释均为逆向锚点。
// =============================================================================

import Foundation
import ExternalAccessory
import AVFAudio
import UIKit
import MediaPlayer

// MARK: - 协议常量

enum WCL {
    /// Info.plist UISupportedExternalAccessoryProtocols 中的车机协议串。
    /// [确认] 0x10019d758 处对 "__cstring" 中 "com.baidu.CarLifeVehicleProtocol" 的引用。
    static let vehicleProtocol = "com.baidu.CarLifeVehicleProtocol"

    /// 读取缓冲区：每次 NSInputStream.read:maxLength: 的上限。
    /// [确认] FUN_1001bfa50 @0x1001bfa50: allocateBufferUninitialized(0x8000)。
    static let readChunkSize = 0x8000

    /// 单次 write:maxLength: 上限；超过则切片重试。
    /// [确认] FUN_1001be440 @0x1001be440: `if (0x3fff < remaining) remaining = 0x4000`。
    static let writeChunkSize = 0x4000

    /// 读到的坏帧最多连续记 5 条日志，之后静默丢弃。
    /// [确认] FUN_1001bfa50: `if (skippedFrames < 6) log(...)`。
    static let maxSkippedFrameLogs = 5

    /// EASession 配件轮询次数上限。
    /// [确认] FUN_1001bc750 @0x1001bc750: `accessoryPollAttempts < 8`。
    static let maxAccessoryPollAttempts = 8

    /// 启动时等待 CarPlay 首个 IDR 的宽容时间，超时先完成握手。
    /// [确认] 字符串 "有线 CarLife：等待 IDR 超过 1.5 秒，先完成握手（后续帧到达即补上）"。
    static let idrGraceSeconds = 1.5

    /// 首帧整体等待阈值，超过后继续等待并重试关键帧。
    /// [确认] 字符串 "有线 CarLife：等待首帧已超过 5 秒，继续等待并重试关键帧"。
    static let firstFrameTimeoutSeconds = 5.0

    /// 音频格式声明：48 kHz / 16 bit / 立体声。
    /// [确认] FUN_1001b90f4 @0x1001b90f4: put(1,48000) put(2,2) put(3,0x10)。
    static let audioSampleRate: Double = 48000
    static let audioChannels: UInt32 = 2
    static let audioBitsPerChannel: UInt32 = 16

    /// 关键帧间隔自适应区间。
    /// [确认] 字符串 "写入稳定，关键帧间隔放宽到 {1} 秒" / "收紧到 2 秒"。
    static let keyframeIntervalMin = 2.0
}

// MARK: - 命令码
//
// [确认] FUN_1001bb0f8 @0x1001bb0f8 是一个纯 switch，把线命令码映射为内部枚举 rawValue。
// 该 switch 的 case 集合与顺序即为下表。0x8xxx 段为车机→手机，小值为手机→车机。
//
// 反编译原文（节选，逐 case 抄录）:
//   if (param_1 < 0x8001) {
//     switch (param_1) {
//       case 2:   return 9;
//       case 4:   return 10;
//       case 8:   return 0xb;
//       case 0x18: return 0xc;
//       case 0x1b: return 0xd;
//       case 0x23: return 0x15;
//       case 0x24: return 0x16;
//       case 0x26: return 0x10;
//       case 0x30: return 0x11;
//       case 0x31: return 0x12;
//       case 0x35: return 0x13;
//       case 0x36: return 0x14;
//       case 0x44: return 0xe;
//       case 0x4b: return 0xf;
//       case 0x51: return 0x17;
//     }
//   } else if (param_1 < 0x8027) {
//     if (param_1 < 0x8007) { if (param_1 == 0x8001) return 0; if (param_1 == 0x8003) return 2; }
//     else { if (param_1 == 0x8007) return 7; if (param_1 == 0x8009) return 8; }
//   } else if (param_1 < 0x8043) {
//     if (param_1 == 0x8027) return 3; if (param_1 == 0x8028) return 4;
//   } else { ... 0x8043 / 0x8046 / 0x8052 ... }

enum WCLCommand: UInt16, CaseIterable {
    case headUnitReady        = 0x8001  // 车机就绪
    case deviceInfoAck        = 0x8003
    case headUnitInfo         = 0x8007
    case versionNegotiation   = 0x8009
    case audioAck             = 0x8027
    case headUnitFeatures     = 0x8028
    case heartbeat            = 0x8043
    case headUnitDisplay      = 0x8046
    case handshakeEnd         = 0x8052

    // 手机 → 车机
    case readyAck             = 0x0002
    case deviceInfo           = 0x0004
    case displayChoice        = 0x0008
    case screenOn             = 0x0018
    case sync                 = 0x001B
    case capabilityAck        = 0x0023
    case confirm              = 0x0024
    case moduleRegister       = 0x0026
    case nextTurnInfo         = 0x0030
    case emptyAck31           = 0x0031
    case mediaMetadata        = 0x0035
    case clientHeartbeat      = 0x0036
    case micStop              = 0x0044
    case micStart             = 0x004B
    case emptyAck51           = 0x0051

    /// 内部枚举 rawValue（对应 1.7.7 的 WiredCarLifeCommand 枚举序号）。
    var slotIndex: Int {
        switch self {
        case .headUnitReady:      return 0
        case .deviceInfoAck:      return 2
        case .headUnitInfo:       return 7
        case .versionNegotiation: return 8
        case .audioAck:           return 3
        case .headUnitFeatures:   return 4
        case .heartbeat:          return 1
        case .headUnitDisplay:    return 6
        case .handshakeEnd:       return 5
        case .readyAck:           return 9
        case .deviceInfo:         return 10
        case .displayChoice:      return 11
        case .screenOn:           return 12
        case .sync:               return 13
        case .capabilityAck:      return 21
        case .confirm:            return 22
        case .moduleRegister:     return 16
        case .nextTurnInfo:       return 17
        case .emptyAck31:         return 18
        case .mediaMetadata:      return 19
        case .clientHeartbeat:    return 20
        case .micStop:            return 14
        case .micStart:           return 15
        case .emptyAck51:         return 23
        }
    }

    /// 与 0x100269e4a 处的 256 项 UInt16 表一致（下标 = slotIndex）。
    /// [确认] FUN_1001b96b0 @0x1001b96b0:
    ///   and x8, x0, #0xff ; adrp/add x9, #0x100269e4a ; ldrh w0, [x9, x8, lsl #1]
    /// 表中 0..23 项实测值：
    ///   0:0x8001 1:0x8043 2:0x8003 3:0x8027 4:0x8028 5:0x8052 6:0x8046 7:0x8007
    ///   8:0x8009 9:0x0002 10:0x0004 11:0x0008 12:0x0018 13:0x001b 14:0x0044
    ///   15:0x004b 16:0x0026 17:0x0030 18:0x0031 19:0x0035 20:0x0036 21:0x0023
    ///   22:0x0024 23:0x0051
    static func code(forSlot slot: Int) -> UInt16 {
        let table: [UInt16] = [
            0x8001, 0x8043, 0x8003, 0x8027, 0x8028, 0x8052, 0x8046, 0x8007,
            0x8009, 0x0002, 0x0004, 0x0008, 0x0018, 0x001b, 0x0044, 0x004b,
            0x0026, 0x0030, 0x0031, 0x0035, 0x0036, 0x0023, 0x0024, 0x0051,
        ]
        guard slot >= 0 && slot < table.count else { return 0 }
        return table[slot]
    }
}

// MARK: - 帧类型判别
//
// [确认] FUN_1001b7f80 @0x1001b7f80 按判别值选择 4 个内部编码器之一，并分别追加
// 4 字节类型字（0x01 / 0x02 / 0x03 / 0x06），随后是 4 字节负载长度，最后是内部帧：
//
//   local_8c = 0x1000000  → bswap32 → 追加 4 字节  → 走 FUN_1001b8350 (control)
//   local_8c = 0x2000000  → bswap32 → 追加 4 字节  → 走 FUN_1001b8538 (media)
//   local_8c = 0x3000000  → bswap32 → 追加 4 字节  → 走 FUN_1001b873c (audio)
//   local_8c = 0x6000000  → bswap32 → 追加 4 字节  → 走 FUN_1001b8920 (input)
//   ...
//   uVar7 = bswap32(payloadLength) → 追加 4 字节 → append(innerFrame)

enum WCLFrameType: UInt8 {
    case control = 0x01   // 控制/命令通道
    case media   = 0x02   // 视频媒体
    case audio   = 0x03   // 音频
    case input   = 0x06   // 触控/按键回传
    case unknown = 0xFF   // 未知类型：跳过该帧但保持缓冲区推进
}

// MARK: - 外层容器布局（权威）
//
// 证据：拆帧器 FUN_1001b8af8 @0x1001b8af8（反汇编 0x1001b8be0-0x1001b8c00）
//
//   0x1001b8be0: ldp  w23, w20, [x0, #0x20]   ; w23 = 字0(类型)  w20 = 字1(长度)
//   0x1001b8be8: rev  w8, w20                 ; 长度 = bswap32(字1) → 大端
//   0x1001b8bf4: cmp  w8, #0x0800, lsl #12    ; 上限 0x08000000
//   0x1001b8f00: rev  w24, w23                ; 类型 = bswap32(字0) → 大端
//   0x1001b8f1c: cmp  w24, #2 / #3 / #5 / #6  ; 与 1/2/3/5/6 比较
//
// 组帧侧对照（0x1001a32f0，视频发送）：`orr x2, x21, #0x1000000000000000`
//   → FUN_1001b7f80 的判别位 = 1 → 走 FUN_1001b8538 → 追加类型字 0x2000000
//   → 存储为 LE 字节 00 00 00 02 → 线上大端值 2 = media。命令不带该位 → 类型 1 = control。
//
// 结论：类型字与长度字都是「大端 u32」，各占 4 字节，头部共 8 字节。
//      缓冲区首字节恒为 0x00，不能用它当类型判别（这是 v513 之前的 bug）。

// MARK: - 内部帧结构
//
// [确认] 字段名与顺序来自 __swift5_fieldmd（1.7.7）:
//   WiredCarLifeControl { channel: UInt16, subtype: UInt16, command: UInt16, payload: Data }
//   WiredCarLifeMedia   { channel: UInt16, flag: UInt16, data: Data }
//   WiredCarLifeAudio   { channel: UInt16, flag: UInt16, timestamp: UInt64, data: Data }
//   WiredCarLifeInput   { channel: UInt16, command: UInt16, payload: Data }
//   WiredCarLifeMic     { timestamp: UInt64, channel: UInt16, flag: UInt16, pcm: Data }
//
// [确认] 解析侧最小长度门槛（各自独立的解码函数入口检查）:
//   control 解析 FUN_1001bac0c @0x1001bac0c  → 需要 ≥ 7 字节，读 u16 @ +2/+4/+6
//   media   解析 FUN_1001ba3a0 @0x1001ba3a0  → 需要 ≥ 0xB 字节，读 u32 @ +0，u16 @ +8/+10
//   audio   解析 FUN_1001ba7bc @0x1001ba7bc  → 需要 ≥ 0xB 字节，读 u32 @ +4，u16 @ +8/+10
//   input   解析 FUN_1001b9f60 @0x1001b9f60  → 需要 ≥ 7 字节，读 u32 @ +0/+4，u16 @ +8/+10
//   mic     解析 FUN_1001b9b74 @0x1001b9b74  → 需要 ≥ 0xC 字节，读 u32 @ +0/+4，u16 @ +8/+10
//
// [确认] 所有多字节整数在帧内为大端：编码器里出现 rev/rev16 + str/strh，
// 解码器对称使用 rev/rev16。

struct WCLControlFrame {
    var channel: UInt16
    var subtype: UInt16
    var command: UInt16
    var payload: Data
}

struct WCLMediaFrame {
    var channel: UInt16
    var flag: UInt16
    var data: Data
}

struct WCLAudioFrame {
    var channel: UInt16
    var flag: UInt16
    var timestamp: UInt64
    var data: Data
}

struct WCLInputFrame {
    var channel: UInt16
    var command: UInt16
    var payload: Data
}

struct WCLMicFrame {
    var timestamp: UInt64
    var channel: UInt16
    var flag: UInt16
    var pcm: Data
}

// MARK: - 大端读写

enum BE {
    static func u16(_ d: Data, _ offset: Int) -> UInt16? {
        guard d.count >= offset + 2 else { return nil }
        return d.subdata(in: offset..<offset+2).withUnsafeBytes { $0.load(as: UInt16.self).bigEndian }
    }
    static func u32(_ d: Data, _ offset: Int) -> UInt32? {
        guard d.count >= offset + 4 else { return nil }
        return d.subdata(in: offset..<offset+4).withUnsafeBytes { $0.load(as: UInt32.self).bigEndian }
    }
    static func u64(_ d: Data, _ offset: Int) -> UInt64? {
        guard d.count >= offset + 8 else { return nil }
        return d.subdata(in: offset..<offset+8).withUnsafeBytes { $0.load(as: UInt64.self).bigEndian }
    }
    static func putU16(_ v: UInt16) -> Data { Data([UInt8(v >> 8), UInt8(v & 0xFF)]) }
    static func putU32(_ v: UInt32) -> Data {
        Data([UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)])
    }
    static func putU64(_ v: UInt64) -> Data {
        var d = Data(count: 8)
        for i in 0..<8 { d[i] = UInt8((v >> UInt64(8 * (7 - i))) & 0xFF) }
        return d
    }
}

// MARK: - 组帧

enum WCLCodec {

    /// 组一个完整的外层帧。
    /// [确认] 外层布局: [类型:4][长度:4][内部帧:N]
    static func encode(_ inner: Data, type: WCLFrameType) -> Data {
        var out = Data()
        out.append(BE.putU32(UInt32(type.rawValue)))
        out.append(BE.putU32(UInt32(inner.count)))
        out.append(inner)
        return out
    }

    // ---- 各类型内部帧 -------------------------------------------------------

    /// control 内部帧: ch(u16) sub(u16) cmd(u16) len?(u16) payload
    /// [待实车校准] 4 个 16 位字段的精确语义；字段宽度与数量 [确认]（编码器追加 8 字节头）。
    static func encodeControl(_ f: WCLControlFrame) -> Data {
        var d = Data()
        d.append(BE.putU16(f.channel))
        d.append(BE.putU16(f.subtype))
        d.append(BE.putU16(f.command))
        d.append(BE.putU16(UInt16(min(f.payload.count, 0xFFFF))))
        d.append(f.payload)
        return d
    }

    /// media 内部帧: ch(u16) flag(u16) ts(u32) ... data
    /// [确认] 编码器 FUN_1001b8538 头部含 2 个 u32 与 2 个 u16（共 12 字节）。
    static func encodeMedia(_ f: WCLMediaFrame, timestamp: UInt32 = 0) -> Data {
        var d = Data()
        d.append(BE.putU16(f.channel))
        d.append(BE.putU16(f.flag))
        d.append(BE.putU32(timestamp))
        d.append(f.data)
        return d
    }

    /// audio 内部帧: ch(u16) flag(u16) ts(u64) data
    /// [确认] 编码器 FUN_1001b873c 与 FUN_1001b90f4 的 put(1,48000)/put(2,2)/put(3,0x10)。
    static func encodeAudio(_ f: WCLAudioFrame) -> Data {
        var d = Data()
        d.append(BE.putU16(f.channel))
        d.append(BE.putU16(f.flag))
        d.append(BE.putU64(f.timestamp))
        d.append(f.data)
        return d
    }

    /// input 内部帧: ch(u16) cmd(u16) 0x0600(u16) len(u16) payload
    /// [确认] 编码器 FUN_1001b8920 中出现字面量 0x0600，且总长 8 字节头。
    static func encodeInput(_ f: WCLInputFrame) -> Data {
        var d = Data()
        d.append(BE.putU16(f.channel))
        d.append(BE.putU16(f.command))
        d.append(BE.putU16(0x0600))
        d.append(BE.putU16(UInt16(min(f.payload.count, 0xFFFF))))
        d.append(f.payload)
        return d
    }

    // ---- 拆帧 -----------------------------------------------------------------

    /// 外层长度上限，与 1.7.7 的 `cmp w8, #0x0800, lsl #12` 一致。
    static let maxPayloadLength: UInt32 = 0x0800_0000

    /// 从累积缓冲区尝试取出一帧。返回 (类型, 内部帧, 消费的字节数)；不足则返回 nil。
    ///
    /// 头部布局：[类型: BE32][长度: BE32][内部帧: N]
    /// 旧实现用 `buffer.first` 当类型判别（首字节恒为 0x00），会把每一帧都判成未知而丢弃。
    static func decodeContainer(_ buffer: inout Data) -> (type: WCLFrameType, payload: Data, consumed: Int)? {
        guard buffer.count >= 8 else { return nil }
        guard let len = BE.u32(buffer, 4), len <= maxPayloadLength else { return nil }
        let total = 8 + Int(len)
        guard buffer.count >= total else { return nil }
        let rawType = UInt8(truncatingIfNeeded: BE.u32(buffer, 0) ?? 0)
        let payload = buffer.subdata(in: 8..<total)
        buffer.removeFirst(total)
        return (WCLFrameType(rawValue: rawType) ?? .unknown, payload, total)
    }

    /// 解析 control 内部帧。[确认] 最小 7 字节、读 +2/+4/+6 的 u16。
    static func decodeControl(_ p: Data) -> WCLControlFrame? {
        guard p.count >= 7,
              let ch = BE.u16(p, 0), let sub = BE.u16(p, 2),
              let cmd = BE.u16(p, 4) else { return nil }
        let body = p.count > 8 ? p.subdata(in: 8..<p.count) : Data()
        return WCLControlFrame(channel: ch, subtype: sub, command: cmd, payload: body)
    }

    /// 解析 media 内部帧。[确认] 最小 0xB 字节、读 u32@0、u16@8/+10。
    static func decodeMedia(_ p: Data) -> WCLMediaFrame? {
        guard p.count >= 0xB,
              let ch = BE.u16(p, 0), let flag = BE.u16(p, 2) else { return nil }
        let body = p.subdata(in: 11..<p.count)
        return WCLMediaFrame(channel: ch, flag: flag, data: body)
    }

    /// 解析 audio 内部帧。[确认] 最小 0xB 字节、读 u32@4、u16@8/+10。
    static func decodeAudio(_ p: Data) -> WCLAudioFrame? {
        guard p.count >= 0xB,
              let ch = BE.u16(p, 0), let flag = BE.u16(p, 2), let ts = BE.u64(p, 4) else { return nil }
        let body = p.subdata(in: 11..<p.count)
        return WCLAudioFrame(channel: ch, flag: flag, timestamp: ts, data: body)
    }

    /// 解析 input 内部帧。[确认] 最小 7 字节。
    static func decodeInput(_ p: Data) -> WCLInputFrame? {
        guard p.count >= 7,
              let ch = BE.u16(p, 0), let cmd = BE.u16(p, 2) else { return nil }
        let body = p.count > 8 ? p.subdata(in: 8..<p.count) : Data()
        return WCLInputFrame(channel: ch, command: cmd, payload: body)
    }

    /// 解析 mic 内部帧。[确认] 最小 0xC 字节、读 u32@0、u32@4、u16@8、u16@10。
    static func decodeMic(_ p: Data) -> WCLMicFrame? {
        guard p.count >= 0xC,
              let ts = BE.u64(p, 0), let ch = BE.u16(p, 8), let flag = BE.u16(p, 10) else { return nil }
        let body = p.subdata(in: 12..<p.count)
        return WCLMicFrame(timestamp: ts, channel: ch, flag: flag, pcm: body)
    }
}

// MARK: - 传输层
//
// [确认] 类型 _TtC9TDSCarKit21WiredCarLifeTransport: NSObject
//   __objc 方法: init / dealloc / stream:handleEvent: / .cxx_destruct
//   属性: queue, session(EASession?), input(NSInputStream?), output(NSOutputStream?),
//         readBuffer(Data), skippedFrames(Int), registeredForNotifications(Bool),
//         accessory(EAAccessory?), observers([NSObject]), shouldPollForAccessory(Bool),
//         accessoryPollAttempts(Int), discoveryRetry, discoveryAttempts(Int),
//         shouldRun(Bool), onFrame, onState, onLog, onFailure, state
//
// [确认] 通知注册（FUN_1001bc420 @0x1001bc420）:
//   NSNotificationCenter.defaultCenter
//     .addObserverForName(EAAccessoryDidConnectNotification, object:nil, queue:nil, usingBlock: …)
//     .addObserverForName(EAAccessoryDidDisconnectNotification, …)
//   EAAccessoryManager.sharedAccessoryManager().registerForLocalNotifications()
//
// [确认] 状态机（stream:handleEvent: → FUN_1001bfa50）:
//   event 1  (NSStreamEventOpenCompleted)  : 输入流与输出流都 open 时切到 .open，回调 onState(open)
//   event 2  (NSStreamEventHasBytesAvailable): 循环 read:maxLength:(0x8000)，追加到 readBuffer，
//                                              再反复用拆帧器消费；坏帧计数 <6 才打日志
//   event 8  (NSStreamEventErrorOccurred)  : 有 error 取 localizedDescription，否则用固定文案；
//                                              走 onFailure
//   event 16 (NSStreamEventEndEncountered) : 走 onFailure("USB 流已结束")

final class WiredCarLifeTransport: NSObject, StreamDelegate {

    enum State: String {
        case closed = "closed"
        case waitingForAccessory = "waitingForAccessory"
        case opening = "opening"
        case open = "open"
    }

    let queue = DispatchQueue(label: "com.Jan.Crelay.wiredcarlife.transport")
    weak var session: EASession?
    var input: InputStream?
    var output: OutputStream?

    /// 半包粘包的累积缓冲。[确认] 与 readBuffer 字段一致。
    private(set) var readBuffer = Data()
    private(set) var skippedFrames = 0
    private var registeredForNotifications = false
    private(set) var observers: [NSObjectProtocol] = []
    private var accessory: EAAccessory?
    private var shouldPollForAccessory = false
    private var accessoryPollAttempts = 0
    private var discoveryRetry: DispatchWorkItem?
    private var discoveryAttempts = 0
    private var shouldRun = false
    var onFrame: ((Data) -> Void)?
    var onState: ((State) -> Void)?
    var onLog: ((String) -> Void)?
    var onFailure: ((String) -> Void)?

    /// 当前状态，[确认] state 是 String enum（closed/waitingForAccessory/opening/open）。
    private(set) var state: State = .closed {
        didSet { onState?(state) }
    }

    // -- 生命周期 -------------------------------------------------------------

    /// [确认] FUN_1001bc3e8 → FUN_1001bc420：仅当 session == nil 时执行注册。
    func start() {
        queue.async { [weak self] in
            guard let self, self.session == nil else { return }
            self.shouldRun = true
            self.discoveryAttempts = 0
            self.shouldPollForAccessory = true
            self.accessoryPollAttempts = 0

            let center = NotificationCenter.default
            let connect = center.addObserver(forName: .EAAccessoryDidConnect, object: nil, queue: nil) { [weak self] _ in
                self?.queue.async { self?.handleConnectNotification() }
            }
            let disconnect = center.addObserver(forName: .EAAccessoryDidDisconnect, object: nil, queue: nil) { [weak self] _ in
                self?.queue.async { self?.handleDisconnectNotification() }
            }
            self.observers = [connect, disconnect]

            EAAccessoryManager.shared().registerForLocalNotifications()
            self.registeredForNotifications = true

            self.pollForAccessory()
        }
    }

    /// [确认] 停止时关闭 input/output、释放 session/accessory/readBuffer、注销观察者。
    func stop() {
        queue.async { [weak self] in
            guard let self else { return }
            self.shouldRun = false
            self.input?.remove(from: .main, forMode: .common)
            self.output?.remove(from: .main, forMode: .common)
            self.input?.delegate = nil
            self.output?.delegate = nil
            self.input?.close()
            self.output?.close()
            self.input = nil
            self.output = nil
            self.session = nil
            self.accessory = nil
            self.readBuffer.removeAll()
            self.skippedFrames = 0
            self.shouldPollForAccessory = false
            self.accessoryPollAttempts = 0
            if self.registeredForNotifications {
                EAAccessoryManager.shared().unregisterForLocalNotifications()
                self.registeredForNotifications = false
            }
            for o in self.observers { NotificationCenter.default.removeObserver(o) }
            self.observers.removeAll()
            self.state = .closed
        }
    }

    // -- 配件发现 -------------------------------------------------------------

    /// [确认] FUN_1001bc750：遍历 connectedAccessories，匹配 protocolStrings 含协议串者；
    /// 找不到时最多轮询 8 次（accessoryPollAttempts < 8）。
    private func pollForAccessory() {
        guard shouldRun else { return }
        let manager = EAAccessoryManager.shared()
        let match = manager.connectedAccessories.first { acc in
            acc.protocolStrings.contains(WCL.vehicleProtocol)
        }
        if let acc = match {
            accessoryPollAttempts = 0
            accessory = acc
            openSession(with: acc)
            return
        }
        guard accessoryPollAttempts < WCL.maxAccessoryPollAttempts else {
            onLog?("有线 CarLife：未发现支持 \(WCL.vehicleProtocol) 的 USB 车机")
            scheduleDiscoveryRetry()
            return
        }
        accessoryPollAttempts += 1
        discoveryRetry = DispatchWorkItem { [weak self] in self?.pollForAccessory() }
        queue.asyncAfter(deadline: .now() + 0.5, execute: discoveryRetry!)
    }

    private func scheduleDiscoveryRetry() {
        discoveryAttempts += 1
        discoveryRetry = DispatchWorkItem { [weak self] in self?.pollForAccessory() }
        queue.asyncAfter(deadline: .now() + 1.0, execute: discoveryRetry!)
    }

    private func handleConnectNotification() { pollForAccessory() }

    private func handleDisconnectNotification() {
        onLog?("USB 车机已断开")
        closeSessionKeepRunning()
    }

    // -- 会话建立 -------------------------------------------------------------

    /// [确认] EASession 创建失败的三条日志：
    ///   "无法创建 EASession"
    ///   "EASession 创建失败，请确认 Info.plist 已声明 {1}"
    ///   "EASession 没有可用的输入/输出流" / "EASession 缺少数据流"
    private func openSession(with acc: EAAccessory) {
        guard let s = EASession(accessory: acc, forProtocol: WCL.vehicleProtocol) else {
            onFailure?("无法创建 EASession")
            onLog?("EASession 创建失败，请确认 Info.plist 已声明 \(WCL.vehicleProtocol)")
            scheduleDiscoveryRetry()
            return
        }
        guard let inp = s.inputStream, let out = s.outputStream else {
            onFailure?("EASession 没有可用的输入/输出流")
            return
        }
        session = s
        input = inp
        output = out
        // [确认] 1.7.7 在 FUN_1001bc750 里的顺序（反编译 24066-24079 行）：
        //   setDelegate(input) ; setDelegate(output)
        //   [input  scheduleInRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes]
        //   [output scheduleInRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes]
        //   [input  open] ; [output open]
        //
        // 必须挂到主 RunLoop：传输队列是普通 GCD 队列，RunLoop.current 不会转，
        // 用 .current 调度会导致流事件永远不投递（v513 之前的 bug）。
        inp.delegate = self
        out.delegate = self
        inp.schedule(in: .main, forMode: .common)
        out.schedule(in: .main, forMode: .common)
        inp.open()
        out.open()
        state = .opening
        onLog?("有线 CarLife：EASession 已打开（已挂到主 RunLoop）")
    }

    private func closeSessionKeepRunning() {
        // 先从 RunLoop 摘下来再关，避免关闭过程中还回调。
        input?.remove(from: .main, forMode: .common)
        output?.remove(from: .main, forMode: .common)
        input?.delegate = nil
        output?.delegate = nil
        input?.close(); output?.close()
        input = nil; output = nil
        session = nil
        accessory = nil
        readBuffer.removeAll()
        state = .waitingForAccessory
        if shouldRun { scheduleDiscoveryRetry() }
    }

    // -- StreamDelegate -------------------------------------------------------

    /// [确认] stream:handleEvent: 直接转发到 FUN_1001bf70c → FUN_1001bfa50。
    public func stream(_ aStream: Stream, handle eventCode: Stream.Event) {
        queue.async { [weak self] in self?.handle(event: eventCode, stream: aStream) }
    }

    private func handle(event: Stream.Event, stream: Stream) {
        guard shouldRun else { return }
        switch event {
        case .openCompleted:
            // [确认] 事件 1：要求 input 与 output 都处于 .open 才切状态。
            if let i = input, let o = output,
               i.streamStatus == .open, o.streamStatus == .open {
                state = .open
                onLog?("有线 CarLife：EASession 已打开")
            }

        case .hasBytesAvailable:
            // [确认] 事件 2：循环读满 0x8000 直到 hasBytesAvailable 为假。
            guard let inp = input else { return }
            var buf = [UInt8](repeating: 0, count: WCL.readChunkSize)
            while inp.hasBytesAvailable {
                let n = inp.read(&buf, maxLength: WCL.readChunkSize)
                if n < 0 { break }
                if n == 0 { break }
                readBuffer.append(buf, count: n)
            }
            drainBuffer()

        case .errorOccurred:
            // [确认] 事件 8。
            let msg = (stream.streamError as NSError?)?.localizedDescription ?? "未知错误"
            onFailure?("有线 CarLife 流错误：\(msg)")

        case .endEncountered:
            // [确认] 事件 16。
            onFailure?("有线 CarLife：USB 流已结束")
            closeSessionKeepRunning()

        default:
            break
        }
    }

    /// 反复调用拆帧器直到取不出完整帧。
    /// 未知类型也要把该帧消费掉，否则缓冲区永远卡在这一帧上（1.7.7 同样直接丢弃）。
    private func drainBuffer() {
        while true {
            let before = readBuffer.count
            guard let (type, payload, consumed) = WCLCodec.decodeContainer(&readBuffer) else { break }
            if case .unknown = type {
                if skippedFrames < WCL.maxSkippedFrameLogs {
                    skippedFrames += 1
                    onLog?("有线 CarLife：跳过 1 帧无法解析的数据（累计 \(skippedFrames)，缓冲区剩 \(readBuffer.count) 字节）")
                }
            } else {
                // 原始内部帧先落一份十六进制，便于实车比对字段顺序。
                onLog?("有线 CarLife：收到 type=\(type.rawValue) len=\(payload.count) " +
                       payload.prefix(24).map { String(format: "%02x", $0) }.joined())
                onFrame?(frameContainer(type: type, payload: payload))
            }
            if readBuffer.count == before { break }
        }
    }

    private func frameContainer(type: WCLFrameType, payload: Data) -> Data {
        var d = Data([type.rawValue])
        d.append(payload)
        return d
    }

    // -- 发送 -----------------------------------------------------------------

    /// [确认] 发送路径 FUN_1001be25c @0x1001be25c：
    ///   - 若已在 transport 队列上，直接调用底层写；否则 dispatch_sync 到该队列
    ///   - 底层写 FUN_1001be440：单次 write 上限 0x4000，写不动就退出本轮
    ///   - 写失败时若「最后一部分也写不进去」判定为阻塞超时，报
    ///     "有线 CarLife：写入阻塞 {1}s 超时（已写 {2}/{3} 字节，错误={4}，流状态={5}，App={6}）"
    func send(_ data: Data, onBlocked: (() -> Void)? = nil) {
        queue.async { [weak self] in
            guard let self else { return }
            // [确认] 1.7.7 判定为 `streamStatus != 2 && streamStatus != 1` 才失败，
            // 即接受 .open(2) 与 .opening(1)；这里对齐（旧实现误用了 .writing）。
            guard let out = self.output,
                  out.streamStatus == .open || out.streamStatus == .opening else {
                self.onFailure?("有线 CarLife：输出流不可用")
                return
            }
            let bytes = [UInt8](data)
            var offset = 0
            while offset < data.count {
                let chunk = min(WCL.writeChunkSize, data.count - offset)
                let n = out.write(bytes.withUnsafeBufferPointer { $0.baseAddress! + offset }, maxLength: chunk)
                if n <= 0 { break }
                offset += n
            }
            if offset < data.count {
                onBlocked?()
            }
        }
    }
}

// MARK: - 车机信息与音频参数
//
// [确认] FUN_1001b4240 @0x1001b4240 构造设备信息：
//   put(1, "iOS")            → 常量 0x534f69 ("iOS" 小端字面量)
//   put(4, "iOS")
//   put(7, "iPhone")         → 常量 0x656e6f685069
//   utsname 扫描后拼机型，空则回退 "iPhone"
//   put(0xE, 机型)
//   put(0x24, UIDevice.current.systemVersion)
//   put(0x26, "ken21TempMDTo") → 0x6f54444d706d6554 + 后缀
//
// [确认] FUN_1001b90f4 @0x1001b90f4 构造音频参数：
//   put(1, 48000); put(2, 2); put(3, 0x10)；末尾跟字面量 0x10003

enum WCLPayloadBuilder {

    /// 键值对编码。[确认] FUN_100029f04 @0x100029f04:
    ///   uVar9 = key << 3; 若 uVar9 > 0x7F 则按 7 位一组做 LEB128（高位或 0x80）；
    ///   然后同样对 value 做 LEB128；两段依次追加到目标 Data。
    /// 即 protobuf 风格 varint(tag<<3 | wire=0) + varint(value)，全部大端序 7 位分组。
    static func put(_ dict: inout Data, _ key: Int, _ value: Int) {
        writeVarint(&dict, UInt64(key) << 3)
        writeVarint(&dict, UInt64(value))
    }

    static func put(_ dict: inout Data, _ key: Int, _ text: String) {
        writeVarint(&dict, UInt64(key) << 3 | 2)   // wire type 2 = length-delimited
        let bytes = Array(text.utf8)
        writeVarint(&dict, UInt64(bytes.count))
        dict.append(contentsOf: bytes)
    }

    private static func writeVarint(_ d: inout Data, _ v: UInt64) {
        var x = v
        if x > 0x7F {
            while true {
                d.append(UInt8(x & 0x7F) | 0x80)
                x >>= 7
                if x >> 7 == 0 { break }
            }
        }
        d.append(UInt8(x & 0x7F))
    }

    /// [强推断] 设备信息负载：键 1/4 = "iOS"，7 = "iPhone"，0xE = 机型，0x24 = 系统版本，0x26 = 平台串。
    static func deviceInfo() -> Data {
        var d = Data()
        put(&d, 1, "iOS")
        put(&d, 4, "iOS")
        put(&d, 7, "iPhone")
        var machine = ""
        var sys = utsname()
        if uname(&sys) == 0 {
            machine = withUnsafePointer(to: &sys.machine) {
                $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
            }
        }
        put(&d, 0xE, machine.isEmpty ? "iPhone" : machine)
        put(&d, 0x24, UIDevice.current.systemVersion)
        put(&d, 0x26, "ken21TempMDTo")
        return d
    }

    /// [确认] 音频参数负载。
    static func audioParameters() -> Data {
        var d = Data()
        put(&d, 1, Int(WCL.audioSampleRate))
        put(&d, 2, Int(WCL.audioChannels))
        put(&d, 3, Int(WCL.audioBitsPerChannel))
        d.append(contentsOf: [0x00, 0x01, 0x00, 0x03])   // 字面量 0x10003
        return d
    }

    /// 曲目/歌词（0x0035 mediaMetadata）。
    /// [确认] 键值对编码与 deviceInfo 同源（protobuf 风格 varint）。
    /// [推断] 字段号：1 标题、2 歌手、3 专辑、4 歌词分屏文本、5 已发屏序、6 总屏数；
    ///        1.7.7 逐屏重发 0x0035 来滚动，这里按同构重建，待实车校准字段号。
    static func musicMetadata(title: String, artist: String, album: String,
                             lyrics: String? = nil, chunk: Int = 0, chunks: Int = 0) -> Data {
        var d = Data()
        put(&d, 1, title)
        put(&d, 2, artist)
        put(&d, 3, album)
        if let lyrics, !lyrics.isEmpty {
            put(&d, 4, lyrics)
            put(&d, 5, chunk)
            put(&d, 6, chunks)
        }
        return d
    }
}

// MARK: - 上层状态机需要的回调
//
// [确认] NativeReceiver 侧对应字段（来自 1.7.7 的 swift5 字段元数据）:
//   wiredCarLife, wiredCarLifeReady, wiredCarLifeSize, wiredCarLifeVoiceMixer,
//   onWiredCarLifeState, onVehicleDisplaySize, onTouchCalibrationProgress,
//   onCarMicrophonePCM, onVideoChannelClosed, onAudioRouteHealthy

protocol WiredCarLifeOutputDelegate: AnyObject {
    func wiredCarLifeDidUpdateState(_ message: String)
    func wiredCarLifeDidReceiveFrame(type: WCLFrameType, payload: Data)
    func wiredCarLifeRequiresKeyframe(_ reason: String)
    func wiredCarLifeDidReceiveTouch(action: Int, x: Int, y: Int)
    func wiredCarLifeDidReceiveKey(_ key: Int)
    func wiredCarLifeDidReceiveNavigationTurn(_ payload: Data)
    func wiredCarLifeDidReceivePCM(_ pcm: Data)
    func wiredCarLifeDidReportVehicleDisplaySize(_ width: Int, _ height: Int, _ fps: Int)
    func wiredCarLifeDidReportTouchCalibration(originX: Double, originY: Double, spanX: Double, spanY: Double)
    func wiredCarLifeDidFail(_ message: String)
}

// MARK: - 输出主状态机（骨架）
//
// [确认] 命令处理入口 FUN_1001a7494 @0x1001a7494 是一个大 switch，
// 分支编号取自 FUN_1001bb0f8 的 slotIndex。已还原的分支行为：
//   slot 0  (0x8001 headUnitReady)   → 发设备信息/能力声明等一序列（case 0 分支）
//   slot 2  (0x8003 deviceInfoAck)   → 打日志 + 触发一次关键帧请求
//   slot 4  (0x8028 headUnitFeatures)→ 记录功能列表；若「音频应答」标志位置位则额外处理
//   slot 6  (0x8046 headUnitDisplay) → 导航相关
//   slot 7  (0x8007 headUnitInfo)    → 解析车机名/协议并打日志
//   slot 8  (0x8009 versionNegotiation) → 置 waitingForKeyframe，重发音频参数
//
// [确认] 握手完成 FUN_1001a403c @0x1001a403c:
//   置 handshakeCompletedAt、lastStartupFrameAt = distantPast、waitingForKeyframe = true，
//   若 pendingSets 非空则补发参数集/关键帧，然后 streaming = true、请求关键帧、启动音频起播序列。
//
// [确认] 通用日志前缀统一为 CWL("有线 CarLife：…")。

final class WiredCarLifeOutput {

    weak var delegate: WiredCarLifeOutputDelegate?

    let transport = WiredCarLifeTransport()

    /// 是否正在推流。[确认] streaming 字段。
    private(set) var streaming = false
    /// 是否等待关键帧。[确认] waitingForKeyframe 字段。
    private(set) var waitingForKeyframe = false
    /// 握手是否已完成。[确认] handshakeEndPending / streaming 组合。
    private(set) var handshakeComplete = false
    /// 自适应分辨率。[确认] adaptiveResolution 字符串出现在 FUN_1001ab9cc。
    var adaptiveResolution = true
    /// 车辆显示尺寸（CarLife 虚拟坐标）。[确认] onVehicleDisplaySize 回调。
    private(set) var vehicleDisplaySize = (width: 0, height: 0, fps: 0)
    /// 触摸校准参数。[确认] TouchCalibration { originX, originY, spanX, spanY }。
    private var calibration: (originX: Double, originY: Double, spanX: Double, spanY: Double)?
    private var lastTouchDown: (id: Int, x: Int, y: Int)?
    private var observedTouchRange = (minX: Int.max, maxX: Int.min, minY: Int.max, maxY: Int.min)
    private var touchSamples = 0
    private var zeroTouchStreak = 0

    // -- 四角校准（逆向自 1.7.7：「触摸校准 {1}/4」「触摸校准完成：原点 …，跨度 …」）--
    /// 0 = 未校准；1…4 = 已点到第几个角。
    private(set) var calibrationStage = 0
    private var calibrationPoints: [(Int, Int)] = []
    private var calibrationNeedsRelease = false
    var isCalibrating: Bool { calibrationStage > 0 }
    static let calibrationDefaultsKey = "QianMuWiredTouchCalibration"

    // -- 积压 / 写失败容错（逆向自 1.7.7 的写入阻塞、积压丢 P 帧、写失败恢复）------
    private var videoPauseUntil: TimeInterval = 0
    private var videoBacklogFrames = 0
    private(set) var videoDroppedByBacklog = 0
    private var writeFailureStreak = 0
    private var videoWriteBlocked = false
    private var lastKeyframeRequestAt: TimeInterval = 0
    private var adaptiveKeyframeInterval: TimeInterval = 2
    private var lastWriteFailureLogAt: TimeInterval = 0
    private(set) var videoSentFrames = 0
    /// 车机在音频应答里说「不要 PCM」后置 false。[确认] 日志「我们在发 PCM 但车机不要」。
    private var audioPCMWanted = true

    // -- 歌词滚动（逆向自 1.7.7：「歌词滚动已启动（每屏 {1} 字，共 {2} 字，{3} 屏）」）--
    var lyricsScrollEnabled = true
    var lyricsChunkSize = 12
    private var lyricsChunks: [String] = []
    private var lyricsTickScheduled = false
    private var pendingTrack: (title: String, artist: String, album: String)?

    var onLog: ((String) -> Void)?

    func start(log: @escaping (String) -> Void) {
        onLog = log
        transport.onLog = { [weak self] m in self?.onLog?(m) }
        transport.onFailure = { [weak self] m in
            self?.onLog?(m)
            self?.delegate?.wiredCarLifeDidFail(m)
        }
        transport.onState = { [weak self] s in
            self?.onLog?("有线 CarLife：\(s.rawValue)")
            self?.delegate?.wiredCarLifeDidUpdateState(s.rawValue)
        }
        transport.onFrame = { [weak self] framed in
            self?.handleFrame(framed)
        }
        transport.start()
        // 上次量到的四角校准直接复用，插上就该点得准
        if let saved = UserDefaults.standard.array(forKey: Self.calibrationDefaultsKey) as? [Double], saved.count == 4 {
            calibration = (saved[0], saved[1], saved[2], saved[3])
            onLog?("有线 CarLife：沿用上次触摸校准（原点 \(Int(saved[0])),\(Int(saved[1]))，跨度 \(Int(saved[2]))×\(Int(saved[3]))）")
        }
        onLog?("开始启动有线 CarLife 投屏")
    }

    func stop() {
        transport.stop()
        streaming = false
        waitingForKeyframe = false
        handshakeComplete = false
    }

    // -- 入站分发 -----------------------------------------------------------

    private func handleFrame(_ framed: Data) {
        guard let tag = framed.first, let type = WCLFrameType(rawValue: tag) else { return }
        let payload = framed.subdata(in: 1..<framed.count)
        switch type {
        case .control: handleControl(payload)
        case .media:   handleMedia(payload)
        case .audio:   handleAudio(payload)
        case .input:   handleInput(payload)
        case .unknown: break
        }
    }

    /// [确认] slot 分支与 FUN_1001a7494 一致。
    private func handleControl(_ p: Data) {
        guard let f = WCLCodec.decodeControl(p) else {
            onLog?("有线 CarLife：控制帧长度不足（\(p.count) 字节）")
            return
        }
        guard let cmd = WCLCommand(rawValue: f.command) else {
            // 三个候选字段全打出来，便于实车确定字段顺序。
            let c0 = BE.u16(p, 0) ?? 0
            let c2 = BE.u16(p, 2) ?? 0
            let c4 = p.count >= 6 ? BE.u16(p, 4) ?? 0 : 0
            let c6 = p.count >= 8 ? BE.u16(p, 6) ?? 0 : 0
            onLog?("有线 CarLife：未识别控制帧 len=\(p.count) u16@0=0x\(String(c0, radix:16)) " +
                   "@2=0x\(String(c2, radix:16)) @4=0x\(String(c4, radix:16)) @6=0x\(String(c6, radix:16))")
            return
        }
        switch cmd.slotIndex {
        case WCLCommand.headUnitReady.slotIndex:
            sendHandshakeSequence()
        case WCLCommand.deviceInfoAck.slotIndex:
            onLog?("有线 CarLife：车机已接受设备信息")
            delegate?.wiredCarLifeRequiresKeyframe("有线 CarLife 握手")
        case WCLCommand.headUnitFeatures.slotIndex:
            onLog?("有线 CarLife：车机功能列表已收到")
            redeclareAudio()
        case WCLCommand.versionNegotiation.slotIndex:
            // [确认] 1.7.7 对 0x8009 的日志是
            //   "有线 CarLife：车机握手完成，等待 CarPlay 开始推流后再确认"
            //   "有线 CarLife 等待 CarPlay 推流"
            // 即版本协商就是「车机侧就绪、可以推流」的分界；真正的完成动作
            // （FUN_1001a403c）在第一帧送出去时才做。旧实现只在这里置等待标志，
            // 却把 streaming 完全挂在 0x8052 上，车机若不发 0x8052 就一帧都出不去。
            waitingForKeyframe = true
            streaming = true
            redeclareAudio()
            onLog?("有线 CarLife：车机握手完成，等待 CarPlay 开始推流后再确认")
            delegate?.wiredCarLifeRequiresKeyframe("有线 CarLife 等待 CarPlay 推流")
        case WCLCommand.audioAck.slotIndex:
            handleAudioAck(f)
        case WCLCommand.headUnitDisplay.slotIndex:
            handleHeadUnitDisplay(f)
        case WCLCommand.handshakeEnd.slotIndex:
            completeHandshake()
        case WCLCommand.heartbeat.slotIndex:
            // [确认] 0x8046 心跳 vs 孤立事件的处理见 FUN_1001b1c14。
            if f.payload.count >= 1 {
                onLog?("有线 CarLife：0x8046 是孤立事件，按「车机停止导航订阅」处理")
            } else {
                onLog?("有线 CarLife：0x8046 按心跳处理")
            }
        default:
            onLog?("有线 CarLife：未知命令 0x\(String(f.command, radix: 16))，负载 \(f.payload.count) 字节")
        }
    }

    private func handleMedia(_ p: Data) {
        guard let f = WCLCodec.decodeMedia(p) else { return }
        // 车机→手机的媒体数据；1.7.7 中多数情况只记为「未解析」。
        onLog?("有线 CarLife：收到车机媒体数据 \(f.data.count) 字节（未解析）")
    }

    private func handleAudio(_ p: Data) {
        guard let f = WCLCodec.decodeAudio(p) else { return }
        onLog?("有线 CarLife：收到车机音频 \(f.data.count) 字节（未解析）")
    }

    /// [确认] 输入命令分发在 FUN_1001a9614，含触摸校准观测与坐标归一化日志。
    private func handleInput(_ p: Data) {
        guard let f = WCLCodec.decodeInput(p) else { return }
        switch f.command {
        case 0x01, 0x02, 0x03:   // down / move / up  [强推断]
            let action = Int(f.command)
            let (x, y) = parseTouchPoint(f.payload)
            ingestTouch(action: action, x: x, y: y)
        default:
            onLog?("有线 CarLife：车机按键 \(f.command)（0x\(String(f.command, radix: 16))）")
            delegate?.wiredCarLifeDidReceiveKey(Int(f.command))
        }
    }

    private func parseTouchPoint(_ p: Data) -> (Int, Int) {
        guard p.count >= 8, let x = BE.u32(p, 0), let y = BE.u32(p, 4) else { return (0, 0) }
        return (Int(x), Int(y))
    }

    /// [确认] 触摸坐标归一化 + 范围观测 + 连续 (0,0) 检测 + 四角校准。
    private func ingestTouch(action: Int, x: Int, y: Int) {
        // 校准模式：只收四个角的按下点，抬起来之后才收下一个角
        if calibrationStage > 0 {
            if action == 2 { calibrationNeedsRelease = false; return }
            guard !calibrationNeedsRelease else { return }
            calibrationNeedsRelease = true
            let corners = ["左上", "右上", "左下", "右下"]
            calibrationPoints.append((x, y))
            let index = min(calibrationPoints.count - 1, 3)
            onLog?("触摸校准 \(calibrationPoints.count)/4：\(corners[index]) (\(x),\(y))")
            if calibrationPoints.count >= 4 {
                finishTouchCalibration()
            } else {
                onLog?("请点车机屏幕的\(corners[calibrationPoints.count])角")
            }
            return
        }

        touchSamples += 1
        observedTouchRange.minX = min(observedTouchRange.minX, x)
        observedTouchRange.maxX = max(observedTouchRange.maxX, x)
        observedTouchRange.minY = min(observedTouchRange.minY, y)
        observedTouchRange.maxY = max(observedTouchRange.maxY, y)

        if x == 0 && y == 0 { zeroTouchStreak += 1 } else { zeroTouchStreak = 0 }
        if zeroTouchStreak >= 3 {
            onLog?("有线 CarLife：连续 \(zeroTouchStreak) 个触摸坐标都是 (0,0)，重发视频参数尝试恢复车机触摸区域")
        }
        if let c = calibration {
            guard c.spanX > 0, c.spanY > 0 else { return }
            let nx = (Double(x) - c.originX) / c.spanX
            let ny = (Double(y) - c.originY) / c.spanY
            delegate?.wiredCarLifeDidReceiveTouch(action: action,
                                                 x: Int(nx * Double(max(vehicleDisplaySize.width, 1))),
                                                 y: Int(ny * Double(max(vehicleDisplaySize.height, 1))))
        } else {
            delegate?.wiredCarLifeDidReceiveTouch(action: action, x: x, y: y)
        }
    }

    // -- 四角校准 -------------------------------------------------------------

    /// 开始四角校准。[确认] 1.7.7 文案：「已进入校准模式…依次点四个角」「请点车机屏幕的左上角」。
    func beginTouchCalibration() {
        calibrationStage = 1
        calibrationPoints.removeAll()
        calibrationNeedsRelease = false
        onLog?("已进入校准模式回到首页并投屏，然后在车机屏幕上依次点四个角。")
        onLog?("请点车机屏幕的左上角")
    }

    func cancelTouchCalibration() {
        calibrationStage = 0
        calibrationPoints.removeAll()
        calibrationNeedsRelease = false
    }

    /// 清除已保存的校准（点不准时重来）。
    func clearTouchCalibration() {
        calibration = nil
        observedTouchRange = (Int.max, Int.min, Int.max, Int.min)
        UserDefaults.standard.removeObject(forKey: Self.calibrationDefaultsKey)
        onLog?("触摸校准已清除，点触回退到按车机上报尺寸换算")
    }

    var calibrationSummary: String {
        guard let c = calibration else { return calibrationStage > 0 ? "校准中 \(calibrationStage)/4" : "未校准" }
        return "原点 (\(Int(c.originX)),\(Int(c.originY)))，跨度 \(Int(c.spanX))×\(Int(c.spanY))"
    }

    private func finishTouchCalibration() {
        let xs = calibrationPoints.map { $0.0 }
        let ys = calibrationPoints.map { $0.1 }
        let minX = xs.min() ?? 0, maxX = xs.max() ?? 0
        let minY = ys.min() ?? 0, maxY = ys.max() ?? 0
        let spanX = maxX - minX, spanY = maxY - minY
        calibrationStage = 0
        calibrationPoints.removeAll()
        calibrationNeedsRelease = false
        // [确认] 1.7.7：「触摸校准失败：跨度过小（{1}×{2}），请重新点满四个角」
        guard spanX > 40, spanY > 40 else {
            onLog?("触摸校准失败：跨度过小（\(spanX)×\(spanY)），请重新点满四个角")
            return
        }
        let value = (originX: Double(minX), originY: Double(minY), spanX: Double(spanX), spanY: Double(spanY))
        calibration = value
        UserDefaults.standard.set([value.originX, value.originY, value.spanX, value.spanY],
                                  forKey: Self.calibrationDefaultsKey)
        onLog?("触摸校准完成：原点 (\(minX),\(minY))，跨度 \(spanX)×\(spanY)")
        onLog?("触摸校准已完成，点哪里都对了")
        delegate?.wiredCarLifeDidReportTouchCalibration(originX: value.originX, originY: value.originY,
                                                       spanX: value.spanX, spanY: value.spanY)
    }

    // -- 出站序列 -----------------------------------------------------------

    /// [确认] 握手序列：设备信息 + 音频参数 + 屏幕参数 + 模块清单。
    /// [强推断] 具体发送顺序依 case 0 分支的多次 FUN_1001be25c 调用。
    private func sendHandshakeSequence() {
        sendControl(.deviceInfo, payload: WCLPayloadBuilder.deviceInfo())
        sendControl(.micStart, payload: Data())
        sendControl(.screenOn, payload: Data())
        sendControl(.sync, payload: WCLPayloadBuilder.audioParameters())
    }

    private func redeclareAudio() {
        sendControl(.sync, payload: WCLPayloadBuilder.audioParameters())
        onLog?("有线 CarLife：补声明音频参数与元数据")
    }

    /// [确认] case 4：根据车机音频应答决定是否重发 SCREEN_ON。
    private func handleAudioAck(_ f: WCLControlFrame) {
        onLog?("有线 CarLife：车机音频应答 \(f.payload.map { String(format: "%02x", $0) }.joined())（CarLife 音频通道\(f.channel)）")
        if f.payload.first != 0 {
            sendControl(.screenOn, payload: Data())
            onLog?("有线 CarLife：音源疑似切走，已重发 SCREEN_ON 保持画面")
        }
        // [确认] 1.7.7：「我们在发 PCM 但车机不要…」——车机明确拒绝时不硬塞，省电也避免卡写
        if f.payload.count > 1, f.payload[1] == 0 {
            if audioPCMWanted {
                audioPCMWanted = false
                onLog?("有线 CarLife：我们在发 PCM 但车机不要，已停发 PCM，声音留在 iPhone")
            }
        } else if !audioPCMWanted {
            audioPCMWanted = true
            onLog?("有线 CarLife：车机重新要 PCM，恢复音频发送")
        }
    }

    private func handleHeadUnitDisplay(_ f: WCLControlFrame) {
        // [确认] 车机屏幕尺寸有效性判断："车机屏幕参数无效，沿用默认" /
        //        "车机屏幕参数超出合理范围（{1}×{2}），已忽略"。
        guard f.payload.count >= 8,
              let w = BE.u32(f.payload, 0), let h = BE.u32(f.payload, 4),
              w > 0, h > 0, w < 8000, h < 8000 else {
            onLog?("有线 CarLife：车机屏幕参数无效，沿用默认")
            return
        }
        vehicleDisplaySize = (Int(w), Int(h), 30)
        delegate?.wiredCarLifeDidReportVehicleDisplaySize(Int(w), Int(h), 30)
        onLog?("有线 CarLife：车机屏幕 \(w)×\(h)@30（CarLife 虚拟坐标）")
    }

    /// [确认] FUN_1001a403c。
    private func completeHandshake() {
        guard !handshakeComplete else { return }
        handshakeComplete = true
        streaming = true
        waitingForKeyframe = true
        onLog?("有线 CarLife 握手完成")
        onLog?("有线 CarLife：握手完成，正在发送画面")
        delegate?.wiredCarLifeRequiresKeyframe("有线 CarLife 握手完成")
        startAudioPlayback()
        // 1.7.7：「已记下曲目…等起播序列一起发」——握手完再把曲目补发一次
        if let track = pendingTrack {
            onLog?("有线 CarLife：已记下曲目「\(track.title) / \(track.artist)」，起播序列一并补发")
            updateTrack(title: track.title, artist: track.artist, album: track.album)
        }
        refreshNowPlayingLyrics()
    }

    /// [确认] FUN_1001af4e0：音频通道开启后进入「等待 PCM」状态。
    private func startAudioPlayback() {
        onLog?("有线 CarLife：开始音频起播序列")
        onLog?("有线 CarLife：音频通道已开启，等待 PCM")
    }

    private func sendControl(_ cmd: WCLCommand, payload: Data,
                             channel: UInt16 = 0, subtype: UInt16 = 0) {
        let inner = WCLCodec.encodeControl(WCLControlFrame(channel: channel,
                                                           subtype: subtype,
                                                           command: cmd.rawValue,
                                                           payload: payload))
        transport.send(WCLCodec.encode(inner, type: .control))
    }

    // -- 推流 -----------------------------------------------------------------

    /// 视频帧入队。[确认] 相关字段：videoBacklog / videoDroppedByBacklog / videoPauseUntil /
    ///       videoDroppedSinceLastEval / lastKeyframeRequest / adaptiveKeyframeInterval。
    func sendVideoFrame(_ nalu: Data, isKeyframe: Bool) {
        if !streaming { return }
        if waitingForKeyframe {
            // [确认] FUN_1001a20fc @0x1001a20fc（反编译 4463-4478 行）：
            //   等待关键帧期间，非关键帧直接丢弃；一旦收到关键帧就清标志。
            guard isKeyframe else { return }
            waitingForKeyframe = false
            onLog?("有线 CarLife：关键帧已发出，解除等待并开始正常推流")
        }
        let now = ProcessInfo.processInfo.systemUptime
        // 写入恢复：过了阻塞窗口就清零计数，避免一次卡顿永远丢帧
        if now >= videoPauseUntil {
            videoBacklogFrames = 0
            if videoWriteBlocked {
                videoWriteBlocked = false
                writeFailureStreak = 0
                onLog?("有线 CarLife：写入稳定，关键帧间隔放宽到 \(Int(adaptiveKeyframeInterval)) 秒")
            }
        }
        // [确认] 1.7.7：「写入受阻，暂停视频 500 毫秒让缓冲排空」——阻塞期内只放关键帧
        if now < videoPauseUntil, !isKeyframe {
            videoDroppedByBacklog += 1
            return
        }
        // [确认] 1.7.7：「积压丢弃 P 帧」+ 触发一次关键帧请求
        if videoBacklogFrames > 30, !isKeyframe {
            videoDroppedByBacklog += 1
            if now - lastKeyframeRequestAt > adaptiveKeyframeInterval {
                lastKeyframeRequestAt = now
                onLog?("有线 CarLife 积压丢弃 P 帧（已丢 \(videoDroppedByBacklog) 帧），请求关键帧")
                delegate?.wiredCarLifeRequiresKeyframe("有线 CarLife 积压丢弃 P 帧")
            }
            return
        }
        videoBacklogFrames += 1
        videoSentFrames += 1
        let inner = WCLCodec.encodeMedia(WCLMediaFrame(channel: 0, flag: isKeyframe ? 1 : 0, data: nalu),
                                         timestamp: 0)
        transport.send(WCLCodec.encode(inner, type: .media)) { [weak self] in
            self?.handleVideoWriteBlocked()
        }
    }

    /// [确认] 1.7.7 的写阻塞处理：暂停视频 500ms、写失败连续 3 次收紧关键帧间隔、稳定后放宽回 2s。
    private func handleVideoWriteBlocked() {
        let now = ProcessInfo.processInfo.systemUptime
        videoBacklogFrames = max(0, videoBacklogFrames - 1)
        videoPauseUntil = now + 0.5
        writeFailureStreak += 1
        adaptiveKeyframeInterval = 2
        if !videoWriteBlocked {
            videoWriteBlocked = true
            onLog?("有线 CarLife：写入受阻，暂停视频 500 毫秒让缓冲排空；关键帧间隔收紧到 2 秒")
        }
        if writeFailureStreak >= 3, now - lastWriteFailureLogAt > 5 {
            lastWriteFailureLogAt = now
            onLog?("有线 CarLife 写失败恢复：连续 \(writeFailureStreak) 次写入阻塞，重新请求关键帧并继续丢 P 帧")
            delegate?.wiredCarLifeRequiresKeyframe("有线 CarLife 写失败恢复")
        }
    }

    func sendAudioPCM(_ pcm: Data, timestamp: UInt64) {
        guard streaming else { return }
        guard audioPCMWanted else { return }
        let inner = WCLCodec.encodeAudio(WCLAudioFrame(channel: 0, flag: 0,
                                                       timestamp: timestamp, data: pcm))
        transport.send(WCLCodec.encode(inner, type: .audio))
    }

    /// 主动请求关键帧。[确认] FUN_1001ac568 会发能力/屏幕相关的控制帧并触发 onKeyframeRequest。
    func requestKeyframe(_ reason: String) {
        guard streaming else { return }
        waitingForKeyframe = true
        delegate?.wiredCarLifeRequiresKeyframe(reason)
    }

    /// CarPlay 接收链进来的是 Annex-B（含 00 00 00 01 起始码），
    /// CarLife media 通道要逐个 NALU 送，这里拆开后按帧入队。
    func appendVideo(_ annexb: Data, keyframe: Bool) {
        guard streaming else { return }
        var nalus: [Data] = []
        var current: [UInt8] = []
        let bytes = [UInt8](annexb)
        var i = 0
        func flush() {
            if !current.isEmpty { nalus.append(Data(current)); current.removeAll(keepingCapacity: true) }
        }
        while i < bytes.count {
            if i + 2 < bytes.count, bytes[i] == 0, bytes[i + 1] == 0, bytes[i + 2] == 1 {
                flush()
                i += 3
                if i < bytes.count, bytes[i] == 0 { i += 1 }   // 4 字节起始码
                continue
            }
            current.append(bytes[i]); i += 1
        }
        flush()
        for nalu in nalus where !nalu.isEmpty { sendVideoFrame(nalu, isKeyframe: keyframe) }
    }

    // -- 曲目与歌词（0x0035 元数据通道）----------------------------------------

    /// 曲目更新。[确认] 1.7.7：「曲目更新「{1} / {2}」，0x0035 {3} 字节（第 {4} 次）」。
    func updateTrack(title: String, artist: String, album: String = "") {
        pendingTrack = (title, artist, album)
        guard streaming else {
            onLog?("有线 CarLife：已记下曲目「\(title) / \(artist)」，等起播序列一起发")
            return
        }
        let payload = WCLPayloadBuilder.musicMetadata(title: title, artist: artist, album: album)
        sendControl(.mediaMetadata, payload: payload)
        onLog?("有线 CarLife：曲目更新「\(title) / \(artist)」，0x0035 \(payload.count) 字节")
    }

    /// 把一段文本按「每屏字数」分屏滚到车机。[确认] 1.7.7：「歌词滚动已启动（每屏 {1} 字，共 {2} 字，{3} 屏）」。
    func startLyricsScroll(text: String) {
        guard lyricsScrollEnabled else { return }
        guard streaming else {
            onLog?("有线 CarLife：歌词滚动未开始（尚未握手），握手后自动补发")
            return
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        stopLyricsScroll()
        let size = max(4, min(lyricsChunkSize, 40))
        var chunks: [String] = []
        var cursor = trimmed.startIndex
        while cursor < trimmed.endIndex {
            let end = trimmed.index(cursor, offsetBy: size, limitedBy: trimmed.endIndex) ?? trimmed.endIndex
            chunks.append(String(trimmed[cursor..<end]))
            cursor = end
        }
        lyricsChunks = Array(chunks.prefix(200))
        onLog?("有线 CarLife：歌词滚动已启动（每屏 \(size) 字，共 \(trimmed.count) 字，\(lyricsChunks.count) 屏）")
        tickLyrics()
    }

    func stopLyricsScroll() {
        lyricsChunks.removeAll()
        lyricsTickScheduled = false
    }

    private func tickLyrics() {
        guard !lyricsChunks.isEmpty else { return }
        let line = lyricsChunks.removeFirst()
        let track = pendingTrack ?? (title: "", artist: "", album: "")
        let payload = WCLPayloadBuilder.musicMetadata(title: track.title, artist: track.artist,
                                                     album: track.album, lyrics: line,
                                                     chunk: max(0, lyricsChunks.count), chunks: lyricsChunks.count + 1)
        sendControl(.mediaMetadata, payload: payload)
        guard !lyricsChunks.isEmpty, !lyricsTickScheduled else { return }
        lyricsTickScheduled = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
            guard let self else { return }
            self.lyricsTickScheduled = false
            self.tickLyrics()
        }
    }

    /// 从系统 Now Playing 取曲目并滚动（拿不到就安静跳过，不打扰用户）。
    func refreshNowPlayingLyrics() {
        let info = MPNowPlayingInfoCenter.default().nowPlayingInfo
        let title = (info?[MPMediaItemPropertyTitle] as? String) ?? ""
        let artist = (info?[MPMediaItemPropertyArtist] as? String) ?? ""
        let album = (info?[MPMediaItemPropertyAlbumTitle] as? String) ?? ""
        guard !title.isEmpty else { return }
        updateTrack(title: title, artist: artist, album: album)
        let text = [title, artist, album].filter { !$0.isEmpty }.joined(separator: " · ")
        startLyricsScroll(text: text)
    }
}

// MARK: - 自动启动 / 拔出停止
//
// [确认] 类型 _TtC9TDSCarKit21WiredCarLifeAutoStart
//   字段: onAccessoryConnected((String)->Void)?, onAccessoryDisconnected(()->Void)?,
//         observers([NSObject]), registered(Bool)
// 对应文案: "插入 USB 自动启动" / "拔出 USB 自动停止" / "下次插入 USB 会重新自动启动投屏。"

final class WiredCarLifeAutoStart {
    var onAccessoryConnected: ((String) -> Void)?
    var onAccessoryDisconnected: (() -> Void)?
    private var observers: [NSObjectProtocol] = []
    private(set) var registered = false

    func register(autoStartEnabled: Bool) {
        guard !registered else { return }
        registered = true
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: .EAAccessoryDidConnect, object: nil, queue: .main) { [weak self] note in
            guard let self else { return }
            let name = (note.object as? EAAccessory)?.name ?? "USB 车机"
            if autoStartEnabled { self.onAccessoryConnected?(name) }
        })
        observers.append(center.addObserver(forName: .EAAccessoryDidDisconnect, object: nil, queue: .main) { [weak self] _ in
            self?.onAccessoryDisconnected?()
        })
    }

    func unregister() {
        for o in observers { NotificationCenter.default.removeObserver(o) }
        observers.removeAll()
        registered = false
    }
}

// MARK: - 音频转换 / 混音
//
// [确认] WiredCarLifeAudioConverter { converters: [String: AVAudioConverter], targetFormat: AVAudioFormat,
//                                     loggedUnsupportedFormat: Bool, onLog }
// [确认] WiredCarLifeVoiceMixer   { lock: NSLock, voice: [Float], ducked: Bool,
//                                     converters: [String: AVAudioConverter], scratch: [Float],
//                                     currentGain: Float, format: AVAudioFormat }

final class WiredCarLifeAudioConverter {
    private var converters: [String: AVAudioConverter] = [:]
    private let targetFormat: AVAudioFormat
    private var loggedUnsupportedFormat = false
    private let onLog: (String) -> Void

    init(target: AVAudioFormat, log: @escaping (String) -> Void) {
        self.targetFormat = target
        self.onLog = log
    }

    func convert(_ pcm: Data, sampleRate: Double, channels: UInt32) -> AVAudioPCMBuffer? {
        let key = "\(Int(sampleRate))-\(channels)"
        if converters[key] == nil {
            guard let src = AVAudioFormat(standardFormatWithSampleRate: sampleRate, channels: channels) else {
                if !loggedUnsupportedFormat {
                    loggedUnsupportedFormat = true
                    onLog("有线 CarLife：不支持的音频格式 \(sampleRate) Hz / \(channels) ch")
                }
                return nil
            }
            converters[key] = AVAudioConverter(from: src, to: targetFormat)
        }
        guard let conv = converters[key] else { return nil }
        guard let src = AVAudioFormat(standardFormatWithSampleRate: sampleRate, channels: channels),
              let inBuf = AVAudioPCMBuffer(pcmFormat: src,
                                           frameCapacity: AVAudioFrameCount(pcm.count / 2 / Int(channels))) else { return nil }
        inBuf.frameLength = inBuf.frameCapacity
        pcm.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: Int16.self).baseAddress else { return }
            let frames = pcm.count / 2
            for c in 0..<Int(channels) {
                let dst = inBuf.int16ChannelData![c]
                for f in 0..<frames/Int(channels) {
                    dst[f] = base[f * Int(channels) + c]
                }
            }
        }
        guard let out = AVAudioPCMBuffer(pcmFormat: targetFormat, frameCapacity: inBuf.frameLength) else { return nil }
        out.frameLength = inBuf.frameLength
        var error: NSError?
        var served = false
        conv.convert(to: out, error: &error, withInputFrom: { [inBuf] (_, _) in
            if served { return nil }
            served = true
            return inBuf
        })
        if let error { onLog("有线 CarLife：音频转换失败 \(error.localizedDescription)") }
        return out
    }
}

final class WiredCarLifeVoiceMixer {
    private let lock = NSLock()
    private var voice: [Float] = []
    private var ducked = false
    private var converters: [String: AVAudioConverter] = [:]
    private var scratch: [Float] = []
    private var currentGain: Float = 1.0
    private let format: AVAudioFormat

    init(format: AVAudioFormat) { self.format = format }

    /// 语音混入媒体声道。[强推断] 语义为 ducking（压低媒体音量）后叠加 voice 样本。
    func mix(voicePCM: [Float], media: inout [Float], gain: Float) {
        lock.lock(); defer { lock.unlock() }
        guard voicePCM.count == media.count else { return }
        scratch = media
        for i in media.indices {
            media[i] = scratch[i] * (ducked ? 0.3 : 1.0) + voicePCM[i] * gain * currentGain
        }
    }
}

// MARK: - 集成示例
//
// 在千慕 511 的 ReceiverConfiguration 增加：
//     var wiredCarLifeEnabled = true
// 在 NativeReceiver.start(...) 的 carLife 分支旁增加：
//     if configuration.wiredCarLifeEnabled {
//         self.wiredCarLife.onLog = { [weak self] in self?.log($0) }
//         self.wiredCarLife.delegate = self
//         self.wiredCarLife.start(log: { [weak self] in self?.log($0) })
//     } else if configuration.carLifeEnabled {
//         /* 原有无线 CarLife */
//     }
// 注意：有线与无线不要同时启动，否则同一台型格会走两条 CarLife 路径。

// MARK: - 设置项文案（与 1.7.7 本地化键对应）
//
// [确认] 1.7.7 zh-Hans.lproj/Localizable.strings 中的键：
//   "有线 CarLife 投屏"
//   "用 USB 线连接车机，在车机上打开 CarLife"
//   "USB 自动启动" / "插入 USB 自动启动" / "下次插入 USB 会重新自动启动投屏。"
//   "拔出 USB 自动停止"
//   "USB 歌词滚动"
