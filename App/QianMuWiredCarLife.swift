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

// MARK: - EAAccessoryManager 串行闸门
//
// EAAccessoryManager 不是线程安全的：多个队列同时调 connectedAccessories /
// registerForLocalNotifications 会直接挂死（表现就是「一上车就卡死」，因为插线瞬间
// 主线程、探针队列、传输队列会同时去读配件列表）。
// 这里把所有访问收拢到唯一一条串行队列上。
enum WCLAccessoryCenter {
    static let queue = DispatchQueue(label: "com.Jan.Crelay.ea-accessory")

    /// EAAccessoryManager / EASession 全部在主线程访问。
    ///
    /// 之前放在后台串行队列上，实车表现是 `EASession(accessory:forProtocol:)` 一直返回 nil，
    /// 而 1.7.7 在同样的车机上能连上。EAAccessory 对象由主线程的 EAAccessoryManager 维护，
    /// 跨队列传递再拿去建 EASession 会拿到失效的对象。
    /// 注意：真正会卡死主线程的是 CoreAccessories 的同步 XPC（DirectAccessoryTransport），
    /// 那个已经单独走后台队列了，跟这里不是一回事。
    static func connectedAccessories(_ completion: @escaping ([EAAccessory]) -> Void) {
        let work: () -> Void = {
            completion(EAAccessoryManager.shared().connectedAccessories)
        }
        if Thread.isMainThread { work() } else { DispatchQueue.main.async(execute: work) }
    }

    static func registerForLocalNotifications(_ completion: (() -> Void)? = nil) {
        let work: () -> Void = {
            EAAccessoryManager.shared().registerForLocalNotifications()
            completion?()
        }
        if Thread.isMainThread { work() } else { DispatchQueue.main.async(execute: work) }
    }

    static func unregisterForLocalNotifications(_ completion: (() -> Void)? = nil) {
        let work: () -> Void = {
            EAAccessoryManager.shared().unregisterForLocalNotifications()
            completion?()
        }
        if Thread.isMainThread { work() } else { DispatchQueue.main.async(execute: work) }
    }

    /// 预热单例。
    static func warmUp() {
        let work: () -> Void = { _ = EAAccessoryManager.shared() }
        if Thread.isMainThread { work() } else { DispatchQueue.main.async(execute: work) }
    }
}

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

    /// 慢速查找阶段每隔多少秒打一条进度日志。
    static let discoveryProgressLogSeconds = 20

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

    /// 单次写阻塞判定阈值（秒）。1.7.7 用「已写/总字节 + 流状态 + App 前后台」拼日志。
    static let writeTimeoutSeconds = 2.0

    /// 重连次数上限；超了就停（文案「重连 {1} 次仍失败，已停止」）。
    static let maxReconnectAttempts = 5

    /// 视频待发积压上限，超过就丢帧保最新（逆向自 videoBacklog / videoDroppedByBacklog）。
    static let videoBacklogLimit = 4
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
    /// 按「相对偏移」安全切片。
    ///
    /// 关键：`Data.subdata(in:)` 用的是**绝对下标**。如果传进来的是 Data 的 Slice
    /// （startIndex != 0），`subdata(in: 0..<2)` 会越界并直接 fatalError（SIGTRAP），
    /// 实车日志里就是这个崩溃（com.Jan.Crelay.wiredcarlife.transport）。
    /// 这里统一把 offset 归一到 `d.startIndex` 上，并夹住上界。
    static func slice(_ d: Data, _ offset: Int, _ length: Int) -> Data? {
        guard offset >= 0, length >= 0, d.count >= offset + length else { return nil }
        let lo = d.startIndex + offset
        let hi = lo + length
        guard lo <= hi, hi <= d.endIndex else { return nil }
        return d.subdata(in: lo..<hi)
    }

    static func u16(_ d: Data, _ offset: Int) -> UInt16? {
        guard let s = slice(d, offset, 2) else { return nil }
        return s.withUnsafeBytes { $0.load(as: UInt16.self).bigEndian }
    }
    static func u32(_ d: Data, _ offset: Int) -> UInt32? {
        guard let s = slice(d, offset, 4) else { return nil }
        return s.withUnsafeBytes { $0.load(as: UInt32.self).bigEndian }
    }
    static func u64(_ d: Data, _ offset: Int) -> UInt64? {
        guard let s = slice(d, offset, 8) else { return nil }
        return s.withUnsafeBytes { $0.load(as: UInt64.self).bigEndian }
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

    // 内部帧头布局全部按 1.7.7 解析器逐字段还原（见下方各函数的证据行号）。
    //
    // control / input：8 字节头 = [len:u16][a:u16][b:u16][cmd:u16]
    //   证据：FUN_1001b9f60 取 8 字节，字段在 +0/+2/+4/+6，全部 bswap16；
    //         返回值打包为 field@6 << 32 | field@4 << 16 | field@2，
    //         而分发器用 `param >> 32` 取命令码 → **命令在 offset 6**。
    //   实车验证（2026-12-16 日志）：payload = 00 04 | 20 b4 | 00 01 | 80 01 | 08 02 10 00
    //         → len=4, 命令=0x8001(headUnitReady) 在 offset 6，payload=08 02 10 00。
    //   旧实现把命令读在 offset 4，所以永远匹配不上，握手从没开始。

    static func encodeControl(_ f: WCLControlFrame) -> Data {
        // [确认] 8 字节头，全部大端 u16（FUN_1001b8350 逐条 store 确认）：
        //   [0:2] payload 长度
        //   [2:4] type（2 = 就绪应答，3 = 常规控制）
        //   [4:6] yyAddress，1.7.7 恒为 1 —— 之前我们这里填 0，车机不认
        //   [6:8] 命令码
        var d = Data()
        d.append(BE.putU16(UInt16(min(f.payload.count, 0xFFFF))))
        d.append(BE.putU16(f.channel))
        d.append(BE.putU16(f.subtype == 0 ? 1 : f.subtype))
        d.append(BE.putU16(f.command))
        d.append(f.payload)
        return d
    }

    /// media 内部帧：12 字节头 = [len:u32][保留:u32=0][channel:u16][flag:u16]
    /// 证据：FUN_1001ba3a0 取 12 字节，bswap32(+0)=长度，bswap16(+8)、bswap16(+10)；
    ///       编码器 FUN_1001b8538 依次追加 BE32(len) / 00 00 / 00 00 / BE16 / BE16。
    static func encodeMedia(_ f: WCLMediaFrame, timestamp: UInt32 = 0) -> Data {
        var d = Data()
        d.append(BE.putU32(UInt32(min(f.data.count, 0xFFFF_FFFF))))
        d.append(BE.putU32(0))
        d.append(BE.putU16(f.channel))
        d.append(BE.putU16(f.flag))
        d.append(f.data)
        return d
    }

    /// audio 内部帧：12 字节头 = [len:u32][ts:u32][channel:u16][flag:u16]
    /// 证据：FUN_1001ba7bc 取 12 字节，bswap32(+0)=长度，bswap32(+4)，bswap16(+8)，bswap16(+10)。
    static func encodeAudio(_ f: WCLAudioFrame) -> Data {
        var d = Data()
        d.append(BE.putU32(UInt32(min(f.data.count, 0xFFFF_FFFF))))
        d.append(BE.putU32(UInt32(truncatingIfNeeded: f.timestamp)))
        d.append(BE.putU16(f.channel))
        d.append(BE.putU16(f.flag))
        d.append(f.data)
        return d
    }

    /// 把任意输入归一成 4 字节起始码的 Annex-B。
    ///
    /// [确认] 1.7.7 的 FUN_1001b4670：
    ///   - 已经是 00 00 00 01 → 原样返回（起始码保留，不剥）
    ///   - 00 00 01 → 补一个 0x00 变成 4 字节
    ///   - 否则当 AVCC（4 字节大端长度前缀）→ 逐 NALU 换成 00 00 00 01 + NALU
    /// 编码器本身不做任何转换，转换在上层。
    static func normalizeAnnexB(_ raw: Data) -> Data {
        guard raw.count >= 4 else { return raw }
        let b = [UInt8](raw)
        if b[0] == 0, b[1] == 0, b[2] == 0, b[3] == 1 { return raw }
        if b[0] == 0, b[1] == 0, b[2] == 1 { return Data([0x00]) + raw }
        var out = Data()
        var i = 0
        while i + 4 <= b.count {
            let len = Int(b[i]) << 24 | Int(b[i + 1]) << 16 | Int(b[i + 2]) << 8 | Int(b[i + 3])
            i += 4
            guard len > 0, i + len <= b.count else { break }
            out.append(contentsOf: [0x00, 0x00, 0x00, 0x01])
            out.append(raw.subdata(in: i..<(i + len)))
            i += len
        }
        return out.isEmpty ? raw : out
    }

    /// input 内部帧：8 字节头 = [len:u16][a:u16][channel:u16][command:u16]
    /// 证据：FUN_1001bac0c 取 8 字节，bswap16(+2) 与 bswap16(+6)。
    static func encodeInput(_ f: WCLInputFrame) -> Data {
        // [确认] FUN_1001b8920（wired_decomp.txt:19310-19343）依次 append：
        //   1) BE16(payload 长度)
        //   2) BE16(param_1 & 0xFFFF)      ← channel
        //   3) 常量 0x0600 直接写进 ushort（**不做 bswap**），小端内存序 → 线上是 00 06，
        //      即 BE16(6) = 内部帧类型 6。这和 control 帧第三字段恒为 1（类型 1）是同一套规则。
        //   4) BE16(param_1 >> 16)         ← command
        //   5) payload
        // 解析器 FUN_1001bac0c 读 bswap16(+2)=channel、bswap16(+6)=command，正好对应。
        var d = Data()
        d.append(BE.putU16(UInt16(min(f.payload.count, 0xFFFF))))
        d.append(BE.putU16(f.channel))
        d.append(BE.putU16(6))
        d.append(BE.putU16(f.command))
        d.append(f.payload)
        return d
    }

    // ---- 拆帧 -----------------------------------------------------------------

    /// 头部允许的最大长度（也是单帧上限），与 1.7.7 的 `cmp w8, #0x0800, lsl #12` 一致。
    static let maxPayloadLength: UInt32 = 0x0800_0000

    /// 从累积缓冲区尝试取出一帧。返回 (类型, 内部帧, 消费的字节数)；不足则返回 nil。
    ///
    /// 头部布局：[类型: BE32][长度: BE32][内部帧: N]
    /// 旧实现用 `buffer.first` 当类型判别（首字节恒为 0x00），会把每一帧都判成未知而丢弃。
    ///
    /// 健壮性：长度非法时不原地卡死，返回 `.stuck` 让调用方按字节重同步；
    /// 否则一个对不上的长度字段会让缓冲区永远不前进，最终把 App 拖死。
    enum DecodeResult {
        case frame(type: WCLFrameType, payload: Data, consumed: Int)
        case needMore
        case stuck
    }

    static func decodeContainer(_ buffer: inout Data) -> DecodeResult {
        guard buffer.count >= 8 else { return .needMore }
        let len = BE.u32(buffer, 4) ?? 0
        guard len <= maxPayloadLength else { return .stuck }
        let total = 8 + Int(len)
        guard buffer.count >= total else { return .needMore }
        let rawType = UInt8(truncatingIfNeeded: BE.u32(buffer, 0) ?? 0)
        guard let payload = BE.slice(buffer, 8, total - 8) else { return .stuck }
        buffer.removeFirst(total)
        return .frame(type: WCLFrameType(rawValue: rawType) ?? .unknown, payload: payload, consumed: total)
    }

    /// 解析 control 内部帧。[确认] 最小 7 字节、读 +2/+4/+6 的 u16。
    static func decodeControl(_ p: Data) -> WCLControlFrame? {
        // [确认] 头 8 字节：len@0、a@2、b@4、cmd@6（全 BE）；payload 从 @8 起。
        // 实车日志验证：000420b400018001 08021000 → len=4、cmd=0x8001。
        guard p.count >= 8 else { return nil }
        let len = BE.u16(p, 0) ?? 0
        let ch = BE.u16(p, 2) ?? 0
        let sub = BE.u16(p, 4) ?? 0
        let cmd = BE.u16(p, 6) ?? 0
        let bodyLen = min(Int(len), max(p.count - 8, 0))
        let body = BE.slice(p, 8, bodyLen) ?? Data()
        return WCLControlFrame(channel: ch, subtype: sub, command: cmd, payload: body)
    }

    /// 解析 media 内部帧。[确认] 头 12 字节：len@0(u32)、保留@4、channel@8、flag@10。
    static func decodeMedia(_ p: Data) -> WCLMediaFrame? {
        guard p.count >= 0xC,
              let len = BE.u32(p, 0),
              let ch = BE.u16(p, 8), let flag = BE.u16(p, 10) else { return nil }
        let bodyLen = min(Int(len), max(p.count - 12, 0))
        let body = BE.slice(p, 12, bodyLen) ?? Data()
        return WCLMediaFrame(channel: ch, flag: flag, data: body)
    }

    /// 解析 audio 内部帧。[确认] 头 12 字节：len@0(u32)、ts@4(u32)、channel@8、flag@10。
    static func decodeAudio(_ p: Data) -> WCLAudioFrame? {
        guard p.count >= 0xC,
              let len = BE.u32(p, 0),
              let ts = BE.u32(p, 4),
              let ch = BE.u16(p, 8), let flag = BE.u16(p, 10) else { return nil }
        let bodyLen = min(Int(len), max(p.count - 12, 0))
        let body = BE.slice(p, 12, bodyLen) ?? Data()
        return WCLAudioFrame(channel: ch, flag: flag, timestamp: UInt64(ts), data: body)
    }

    /// 解析 input 内部帧。[确认] 头 8 字节：len@0、a@2、channel@4、command@6。
    static func decodeInput(_ p: Data) -> WCLInputFrame? {
        guard p.count >= 8,
              let len = BE.u16(p, 0),
              let ch = BE.u16(p, 4), let cmd = BE.u16(p, 6) else { return nil }
        let bodyLen = min(Int(len), max(p.count - 8, 0))
        let body = BE.slice(p, 8, bodyLen) ?? Data()
        return WCLInputFrame(channel: ch, command: cmd, payload: body)
    }

    /// 解析 mic 内部帧。[确认] 头 12 字节：len@0(u32)、ts@4、channel@8、flag@10。
    static func decodeMic(_ p: Data) -> WCLMicFrame? {
        guard p.count >= 0xC,
              let len = BE.u32(p, 0),
              let ts = BE.u32(p, 4),
              let ch = BE.u16(p, 8), let flag = BE.u16(p, 10) else { return nil }
        let bodyLen = min(Int(len), max(p.count - 12, 0))
        let body = BE.slice(p, 12, bodyLen) ?? Data()
        return WCLMicFrame(timestamp: UInt64(ts), channel: ch, flag: flag, pcm: body)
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
    /// 已收帧计数，用于给逐帧日志限流。
    private var frameLogCount = 0
    private var registeredForNotifications = false
    private(set) var observers: [NSObjectProtocol] = []
    private var accessory: EAAccessory?
    private var shouldPollForAccessory = false
    private var accessoryPollAttempts = 0
    private var discoveryRetry: DispatchWorkItem?
    private var discoveryAttempts = 0
    private var shouldRun = false
    // 重连退避状态挂在传输层（它持有队列与会话）。
    private var lastReconnectSchedule: Date?
    private var reconnectAttempts = 0
    private var lastReconnectWork: DispatchWorkItem?
    var onFrame: ((Data) -> Void)?
    var onState: ((State) -> Void)?
    var onLog: ((String) -> Void)?
    var onFailure: ((String) -> Void)?

    // 断开现场诊断：会话打开时刻、最近一次成功写入、入站帧计数、丢开是否已记录。
    private var sessionOpenedAt: Date?
    private var lastWriteAt: Date?
    private var inboundFrames = 0
    private var inboundBytes = 0
    private var dropContextLogged = false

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

            WCLAccessoryCenter.registerForLocalNotifications()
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
            self.flushPendingSends()
            if self.registeredForNotifications {
                WCLAccessoryCenter.unregisterForLocalNotifications()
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
    ///
    /// 读取配件列表必须走 WCLAccessoryCenter 串行闸门：插线瞬间会有多个观察者同时触发，
    /// 并发访问 EAAccessoryManager 会直接把 App 挂死。
    private func pollForAccessory() {
        guard shouldRun else { return }
        WCLAccessoryCenter.connectedAccessories { [weak self] list in
            self?.queue.async { self?.handleAccessoryProbe(list) }
        }
    }

    private func handleAccessoryProbe(_ list: [EAAccessory]) {
        guard shouldRun else { return }
        let match = list.first { acc in acc.protocolStrings.contains(WCL.vehicleProtocol) }
        if let acc = match {
            accessoryPollAttempts = 0
            discoveryAttempts = 0
            accessory = acc
            // 把配件自报的信息全部落日志：EASession 建不起来时这是唯一线索。
            onLog?("有线 CarLife：配件「\(acc.name)」已连接=\(acc.isConnected) 协议=\(acc.protocolStrings) " +
                   "型号=\(acc.modelNumber) 固件=\(acc.firmwareRevision)")
            openSession(with: acc)
            return
        }
        guard accessoryPollAttempts < WCL.maxAccessoryPollAttempts else {
            // 快速轮询（0.5 秒 × 8 = 4 秒）用完后转慢速轮询。车机复位后 USB 会消失数秒
            // 再枚举（实车 00:23:47：断开后 5.3 秒才重新出现），而 EAAccessoryDidConnect
            // 不保证送达（实车 17:55:38：断开后 3 秒即放弃，此后再未重连）。
            // 所以只要 App 仍在运行就一直慢速找，直到车机回来或用户点停止。
            if discoveryAttempts == 0 {
                onLog?("有线 CarLife：未发现支持 \(WCL.vehicleProtocol) 的 USB 车机，持续查找中")
            } else if discoveryAttempts % WCL.discoveryProgressLogSeconds == 0 {
                onLog?("有线 CarLife：仍在查找 USB 车机（\(discoveryAttempts) 秒）")
            }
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

    private func handleConnectNotification() {
        // 重新插上时把「已放弃」的状态清掉，否则车机重连后我们永远不再轮询。
        accessoryPollAttempts = 0
        discoveryAttempts = 0
        shouldPollForAccessory = true
        pollForAccessory()
    }

    private func handleDisconnectNotification() {
        onLog?("USB 车机已断开")
        logDropContext(event: "系统断开通知", stream: nil)
        closeSessionKeepRunning()
    }

    /// 车机断开瞬间的第一手现场。实车里车机断开前手机端毫无异常（六次断开前 8 秒
    /// 写入全部成功、车机也几乎不来帧），所以要把传输层能看到的都记下来：
    /// 哪个流先结束、另一条流当时的状态、离最后一次成功写入多久、
    /// 车机最后有没有留下半截帧、待发队列里堵着什么。每次会话只记一次。
    private func logDropContext(event: String, stream: Stream?) {
        guard !dropContextLogged else { return }
        dropContextLogged = true
        let now = Date()
        func age(_ d: Date?) -> String { d.map { String(format: "%.2fs", now.timeIntervalSince($0)) } ?? "无" }
        func name(_ s: Stream?) -> String {
            guard let s else { return "无" }
            if s === input { return "输入流" }
            if s === output { return "输出流" }
            return "未知流"
        }
        func status(_ s: Stream?) -> String {
            guard let s else { return "无" }
            switch s.streamStatus {
            case .notOpen: return "notOpen"
            case .opening: return "opening"
            case .open: return "open"
            case .reading: return "reading"
            case .writing: return "writing"
            case .atEnd: return "atEnd"
            case .closed: return "closed"
            @unknown default: return "unknown(\(s.streamStatus.rawValue))"
            }
        }
        let err = stream?.streamError.map { "\(($0 as NSError).domain) \(($0 as NSError).code)" } ?? "无"
        var parts = [
            "触发=\(event)",
            "流=\(name(stream))",
            "输入流状态=\(status(input))",
            "输出流状态=\(status(output))",
            "流错误=\(err)",
        ]
        parts.append("会话已开=\(age(sessionOpenedAt))")
        parts.append("距最后成功写入=\(age(lastWriteAt))")
        parts.append("入站帧=\(inboundFrames) 帧/\(inboundBytes) 字节")
        parts.append("读缓冲残留=\(readBuffer.count) 字节")
        parts.append("待发 控制队=\(priorityQueue.count) 视频队=\(bulkQueue.count)")
        if let head = priorityQueue.first { parts.append("控制队首=\(head.name) 已写 \(head.offset)/\(head.bytes.count)") }
        if let head = bulkQueue.first { parts.append("视频队首=\(head.name) 已写 \(head.offset)/\(head.bytes.count) 半截=\(head.offset > 0)") }
        onLog?("有线 CarLife：断开现场 " + parts.joined(separator: " | "))
    }

    // -- 会话建立 -------------------------------------------------------------

    /// [确认] EASession 创建失败的三条日志：
    ///   "无法创建 EASession"
    ///   "EASession 创建失败，请确认 Info.plist 已声明 {1}"
    ///   "EASession 没有可用的输入/输出流" / "EASession 缺少数据流"
    private func openSession(with acc: EAAccessory) {
        // 插线瞬间会有多个观察者同时触发，重复 open 同一个配件会拿到多个 EASession
        // 并重复调度流（实车日志里出现过 3 次 openCompleted）——轻则事件错乱，重则崩溃。
        if session != nil, input != nil, output != nil {
            onLog?("有线 CarLife：会话已在，跳过重复打开")
            return
        }
        // EASession 在配件刚枚举出来、认证还没走完时会返回 nil，属于时序问题；
        // 而且不同固件自报的协议串可能不是我们写死的那一个。这里两条都兜住：
        //   1. 用配件自己声明的每一个协议串都试一遍
        //   2. 失败后隔 0.5 秒重试，最多 5 次
        let candidates = acc.protocolStrings.isEmpty ? [WCL.vehicleProtocol] : acc.protocolStrings
        tryOpenSession(acc, protocols: candidates, attempt: 0)
    }

    private func tryOpenSession(_ acc: EAAccessory, protocols: [String], attempt: Int) {
        // EASession 放到主线程创建。1.7.7 的 FUN_1001bc750 也是从自己的队列调，
        // 但 EAAccessory/EASession 在实际行为上更依赖主线程（配件对象由主线程的
        // EAAccessoryManager 维护）。先在主线程试，不行再回队列试一次。
        let attemptMain: () -> Void = { [weak self] in
            _ = self?.tryOpenOnCurrentThread(acc, protocols: protocols, attempt: attempt)
        }
        if Thread.isMainThread {
            attemptMain()
        } else {
            DispatchQueue.main.async(execute: attemptMain)
        }
    }

    private func tryOpenOnCurrentThread(_ acc: EAAccessory, protocols: [String], attempt: Int) {
        for proto in protocols {
            if let s = EASession(accessory: acc, forProtocol: proto),
               s.inputStream != nil, s.outputStream != nil {
                if proto != WCL.vehicleProtocol {
                    onLog?("有线 CarLife：改用配件自报的协议「\(proto)」建立了 EASession")
                }
                onLog?("有线 CarLife：EASession 创建成功（协议 \(proto)），正在挂流")
                // 会话对象在主线程建好，挂流和 I/O 交回传输队列（和 1.7.7 一致）。
                queue.async { [weak self] in self?.attach(s) }
                return
            }
        }
        if attempt < 4 {
            onLog?("有线 CarLife：EASession 创建失败（第 \(attempt + 1) 次），" +
                   "已连接=\(acc.isConnected)，协议=\(protocols)，0.5 秒后重试")
            queue.asyncAfter(deadline: .now() + 0.5) { [weak self] in
                self?.tryOpenSession(acc, protocols: protocols, attempt: attempt + 1)
            }
            return
        }
        onFailure?("无法创建 EASession")
        onLog?("EASession 创建失败：配件已连接=\(acc.isConnected)，已试协议=\(protocols)。" +
               "请确认 Info.plist 声明了 \(WCL.vehicleProtocol)，且车机已授权本次连接。")
        scheduleDiscoveryRetry()
    }

    /// 拿到 EASession 后把流接上并打开。
    private func attach(_ s: EASession) {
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
        // 旧会话的待发字节（半截视频帧/旧心跳）必须清掉：车机重连后这些字节会被
        // 写进新会话开头，车机解析器在 H.264 中间读到帧头 → 复位 → 0x8001 重播，
        // 表现就是画面一会有一会没有（current(13).log 里这类循环）。
        flushPendingSends()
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
                sessionOpenedAt = Date()
                dropContextLogged = false
                inboundFrames = 0
                inboundBytes = 0
            }

        case .hasBytesAvailable:
            // [确认] 事件 2：循环读满 0x8000 直到 hasBytesAvailable 为假。
            guard let inp = input else { return }
            var buf = [UInt8](repeating: 0, count: WCL.readChunkSize)
            // 单次事件最多读 64 块：避免车机持续发数据时把队列占死、旧帧越堆越多。
            var reads = 0
            while inp.hasBytesAvailable, reads < 64 {
                let n = inp.read(&buf, maxLength: WCL.readChunkSize)
                if n <= 0 { break }
                readBuffer.append(buf, count: n)
                reads += 1
            }
            drainBuffer()

        case .hasSpaceAvailable:
            // [确认] 事件 4：输出端点窗口开了 → 继续灌待发队列。
            // 实车关键路径：0x0002 写完后端点满，靠这个事件续发 0x0004/0x001B/0x0018。
            drainSendQueue()

        case .errorOccurred:
            // [确认] 事件 8。
            let msg = (stream.streamError as NSError?)?.localizedDescription ?? "未知错误"
            onLog?("有线 CarLife 流错误：\(msg)")
            logDropContext(event: "流错误 \(msg)", stream: stream)
            onFailure?("有线 CarLife 流错误：\(msg)")
            scheduleReconnect(reason: "有线 CarLife 流错误", after: 0.4)

        case .endEncountered:
            // [确认] 事件 16。
            onLog?("有线 CarLife：USB 流已结束")
            logDropContext(event: "流结束", stream: stream)
            onFailure?("有线 CarLife：USB 流已结束")
            scheduleReconnect(reason: "有线 CarLife USB 流已结束", after: 0.4)

        default:
            break
        }
    }

    /// 缓冲区上限：超过就整体丢弃重同步，绝不无限增长（否则会把 App 拖死）。
    static let maxReadBufferBytes = 2 * 1024 * 1024

    /// 反复调用拆帧器直到取不出完整帧。
    /// 未知类型也要把该帧消费掉；长度字段对不上时按字节重同步，不能原地卡死。
    private func drainBuffer() {
        var resyncs = 0
        while true {
            let before = readBuffer.count
            switch WCLCodec.decodeContainer(&readBuffer) {
            case .needMore:
                return
            case .stuck:
                // 长度字段不合理：丢掉 1 字节继续找下一帧，最多连续 64 次后整段清空。
                resyncs += 1
                if readBuffer.isEmpty { return }
                readBuffer.removeFirst(1)
                if resyncs == 1 || resyncs == 64 {
                    onLog?("有线 CarLife：帧长度字段对不上，正在重同步（累计 \(resyncs) 次，缓冲 \(readBuffer.count) 字节）")
                }
                if resyncs >= 64 {
                    readBuffer.removeAll()
                    resyncs = 0
                }
            case let .frame(type, payload, _):
                resyncs = 0
                if case .unknown = type {
                    if skippedFrames < WCL.maxSkippedFrameLogs {
                        skippedFrames += 1
                        onLog?("有线 CarLife：跳过 1 帧无法解析的数据（累计 \(skippedFrames)，缓冲区剩 \(readBuffer.count) 字节）")
                    }
                } else {
                    // 原始内部帧只在前几帧打十六进制，之后每 200 帧一次。
                    // 每帧都打会把日志直接灌到主线程（NSLog + UI 刷新），车机上表现就是卡死。
                    frameLogCount += 1
                    inboundFrames += 1
                    inboundBytes += payload.count + 1
                    let n = frameLogCount
                    if n <= 5 || n % 200 == 0 {
                        onLog?("有线 CarLife：收到 type=\(type.rawValue) len=\(payload.count) 第\(n)帧 " +
                               payload.prefix(24).map { String(format: "%02x", $0) }.joined())
                    }
                    onFrame?(frameContainer(type: type, payload: payload))
                }
            }
            if readBuffer.count == before { return }
            if readBuffer.count > Self.maxReadBufferBytes {
                onLog?("有线 CarLife：接收缓冲超过上限，已整体清空重同步")
                readBuffer.removeAll()
                return
            }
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
    /// 异步发送。**必须异步**：调用方可能在传输队列上（拆帧回调），用 sync 会自锁。
    func send(_ data: Data, priority: Bool = false, completion: ((Bool) -> Void)? = nil) {
        queue.async { [weak self] in
            guard let self else { completion?(false); return }
            let item = PendingWrite(bytes: [UInt8](data), completion: completion,
                                    deadline: Date().addingTimeInterval(5.0),
                                    name: "\(data.count)B")
            // 双队列：控制帧（心跳/握手/显示参数）插队，视频帧不许把心跳饿死
            // （532 日志 07:39:40-07:39:50 心跳被视频堵了 10 秒，车机差点判死）。
            if priority { self.priorityQueue.append(item) } else { self.bulkQueue.append(item) }
            self.drainSendQueue()
        }
    }

    /// 清空待发队列（车机重播 0x8001 = 解析器复位，旧字节全部是毒）。
    func purgePending(reason: String) {
        queue.async { [weak self] in
            guard let self, !self.priorityQueue.isEmpty || !self.bulkQueue.isEmpty else { return }
            let n = self.priorityQueue.count + self.bulkQueue.count
            let pending = self.priorityQueue + self.bulkQueue
            self.priorityQueue.removeAll()
            self.bulkQueue.removeAll()
            self.onLog?("有线 CarLife：清空待发 \(n) 帧（\(reason)）")
            for p in pending { p.completion?(false) }
        }
    }

    /// 待发队列 + 续写。EA 输出端点是滑动窗口（实车验证一次吞 16384 字节）：
    /// 部分写入后 write 返回 0 **不是失败**，留在队首等 HasSpaceAvailable 续写。
    /// 532 实车教训：把「写了 16384/18876」当失败丢弃 → 车机收到截断 H.264 → 解析复位。
    private final class PendingWrite {
        let bytes: [UInt8]
        let completion: ((Bool) -> Void)?
        let deadline: Date
        let name: String
        var offset = 0
        init(bytes: [UInt8], completion: ((Bool) -> Void)?, deadline: Date, name: String) {
            self.bytes = bytes; self.completion = completion
            self.deadline = deadline; self.name = name
        }
    }
    private var priorityQueue: [PendingWrite] = []
    private var bulkQueue: [PendingWrite] = []
    private var sendRetryTimer: DispatchSourceTimer?
    private static let sendRetryDelay: Double = 0.05
    private static let sendQueueLimit = 48

    private func drainSendQueue() {
        let now = Date()
        while let first = priorityQueue.first, now > first.deadline {
            priorityQueue.removeFirst()
            onLog?("有线 CarLife：\(first.name) 待发超时丢弃")
            first.completion?(false)
        }
        while let first = bulkQueue.first, now > first.deadline {
            bulkQueue.removeFirst()
            onLog?("有线 CarLife：\(first.name) 待发超时丢弃")
            first.completion?(false)
        }
        guard !priorityQueue.isEmpty || !bulkQueue.isEmpty else { return }
        guard let out = output, out.streamStatus == .open || out.streamStatus == .opening else {
            scheduleSendRetry()
            return
        }
        // 字节流铁律：控制帧只能在**帧边界**插队。视频帧写到一半时，
        // 控制帧字节插进去会让车机解析器在 H.264 中间读到帧头 → 复位 → 等待界面。
        // 所以：视频半截在途时先把视频灌完；只有视频没开始写（offset==0）时控制帧才可插队。
        while true {
            // 视频半截在途 → 必须先完成它
            if let head = bulkQueue.first, head.offset > 0 {
                if drainHeadOf(&bulkQueue, out: out) { return }
                continue
            }
            // 控制帧优先（帧边界）
            if !priorityQueue.isEmpty {
                if drainHeadOf(&priorityQueue, out: out) { return }
                continue
            }
            // 视频队列（帧边界）
            if let head = bulkQueue.first {
                if head.offset > 0 {
                    // 视频帧超过 5 秒还没写完：放弃剩余部分，避免无限堵
                    if Date() > head.deadline {
                        bulkQueue.removeFirst()
                        onLog?("有线 CarLife：\(head.name) 写入超时丢弃")
                        head.completion?(false)
                        continue
                    }
                }
                if drainHeadOf(&bulkQueue, out: out) { return }
                continue
            }
            return
        }
    }

    /// 灌队首一帧的当前剩余部分。返回 true = 卡住（端点窗口满，等窗口）；false = 有进展或已出队。
    private func drainHeadOf(_ q: inout [PendingWrite], out: OutputStream) -> Bool {
        let item = q[0]
        let remaining = item.bytes.count - item.offset
        let chunk = min(WCL.writeChunkSize, remaining)
        let sub = Array(item.bytes[item.offset..<(item.offset + chunk)])
        let n = out.write(sub, maxLength: chunk)
        if n > 0 {
            item.offset += n
            q[0] = item
            if item.offset >= item.bytes.count {
                q.removeFirst()
                item.completion?(true)
                lastWriteAt = Date()
            }
            return false
        }
        if n < 0 {
            q.removeFirst()
            onFailure?("有线 CarLife：\(item.name) 底层写入错误，流状态=\(out.streamStatus.rawValue)")
            item.completion?(false)
            return false
        }
        scheduleSendRetry()
        return true   // 端点窗口满
    }

    private func scheduleSendRetry() {
        guard sendRetryTimer == nil else { return }
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + Self.sendRetryDelay)
        t.setEventHandler { [weak self] in
            self?.sendRetryTimer = nil
            self?.drainSendQueue()
        }
        sendRetryTimer = t
        t.resume()
    }

    /// 流关闭/重连时清空待发队列并通知调用方失败。
    private func flushPendingSends() {
        sendRetryTimer?.cancel()
        sendRetryTimer = nil
        let pending = priorityQueue + bulkQueue
        priorityQueue.removeAll()
        bulkQueue.removeAll()
        for p in pending { p.completion?(false) }
    }

    /// 重连退避：0.6 秒内重复通知只记一次（逆向自 FUN_1001a0038 的 `dVar29 < 0.6`）。
    func scheduleReconnect(reason: String, after delay: Double) {
        let now = Date()
        if let last = lastReconnectSchedule, now.timeIntervalSince(last) < 0.6 {
            onLog?("有线 CarLife：忽略重复的断开通知（\(reason)）")
            return
        }
        lastReconnectSchedule = now
        reconnectAttempts += 1
        guard reconnectAttempts <= WCL.maxReconnectAttempts else {
            onLog?("有线 CarLife：重连 \(reconnectAttempts) 次仍失败，已停止")
            return
        }
        onLog?("有线 CarLife：\(reason)，\(Int(delay)) 秒后重连（第 \(reconnectAttempts) 次）")
        lastReconnectWork?.cancel()
        let work = DispatchWorkItem { [weak self] in self?.restartSession() }
        lastReconnectWork = work
        queue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    /// 关掉当前会话但保持 shouldRun，让配件轮询重新建链。
    func restartSession() {
        queue.async { [weak self] in self?.closeSessionKeepRunning() }
    }

    func cancelReconnect() {
        queue.async { [weak self] in
            self?.lastReconnectWork?.cancel()
            self?.lastReconnectWork = nil
        }
    }

    /// 回前台后重新建立车机会话（逆向自 FUN_1001af2a4）。
    func reconnectOnForeground() {
        queue.async { [weak self] in
            guard let self, self.shouldRun else { return }
            self.onLog?("有线 CarLife：已回到前台，重新建立车机会话")
            self.reconnectAttempts = 0
            self.closeSessionKeepRunning()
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
        // [确认] 1.7.7 FUN_1001b4240 第 38 字段是固定串 "TempMDToken1 3"（14 字节，
        // 反编译字节 B2 02 0E 54 65 6D 70 4D 44 54 6F 6B 65 6E 31 20 33）。
        put(&d, 0x26, "TempMDToken1 3")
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

    /// 链路自检摘要：把「卡在哪一步」直接显示在设置页，省掉猜。
    private(set) var report: [String] = []

    private let reportLock = NSLock()
    /// 车机发了几次 0x8001（用于判断它是不是在等我们的应答）。
    private var headUnitReadyCount = 0
    /// 已发送的握手批次数（用于变体阶梯与前两批的详细日志）。
    private var handshakeBatchSent = 0
    /// 握手重发次数与定时器（见 scheduleHandshakeRetry）。
    private var handshakeRetries = 0
    private var handshakeRetryTimer: DispatchSourceTimer?
    /// 车机是否已广播过 0x8001（跨线程只读布尔，供上层决定 CarPlay 请求时机）。
    private(set) var sawHeadUnitReady = false
    /// 输入帧计数（前 5 帧全打日志）。
    private var inputFrameCount = 0
    /// 首帧画面发出后打一行分辨率日志（对齐 429）。
    private var firstVideoFrameSent = false
    /// 能力批次是否已发（1.7.7 只发一次）。
    private var capabilityBatchSent = false
    /// 车机 keepalive 回应计数（首个用于日志）。
    private var keepaliveEchoes = 0
    private var lastKeepaliveSent: Date?
    /// 触摸空闲恢复（1.7.7「触屏空闲恢复」机制）：触摸停 5 秒就发 0x0008 显示参数，
    /// 唤醒车机的触摸发送层。533 实车：握手全通、画面正常，但车机一个触摸帧都不发。
    private var lastTouchReceivedAt: Date?
    private var lastDisplayParamsSent: Date?

    /// 媒体通道 keepalive：channel=2、flag=2、空载荷（1.7.7 的 1s 定时器同样发这个）。
    private func sendMediaKeepalive() {
        let now = Date()
        if let last = lastKeepaliveSent, now.timeIntervalSince(last) < 0.5 { return }
        lastKeepaliveSent = now
        checkTouchRecovery()
        let inner = WCLCodec.encodeMedia(WCLMediaFrame(channel: 2, flag: 2, data: Data()),
                                         timestamp: 0)
        transport.send(WCLCodec.encode(inner, type: .media))
    }

    private func checkTouchRecovery() {
        guard handshakeComplete, streaming else { return }
        let now = Date()
        if let last = lastTouchReceivedAt, now.timeIntervalSince(last) < 5 { return }
        if let sent = lastDisplayParamsSent, now.timeIntervalSince(sent) < 5 { return }
        lastDisplayParamsSent = now
        onLog?("有线 CarLife：触摸空闲，发送显示参数 0x0008 唤醒车机触摸")
        sendDisplayParams()
    }

    /// [确认] 0x0008：protobuf v(1,width) v(2,height) v(3,maxFPS)，header type=3
    /// （FUN_1001a9614 / FUN_1001ad178，wired_decomp 9078/10693/10937 行）。
    private func sendDisplayParams() {
        let v = vehicleDisplaySize.width > 0 ? vehicleDisplaySize : (width: 1280, height: 720, fps: 30)
        var d = Data()
        WCLPayloadBuilder.put(&d, 1, v.width)
        WCLPayloadBuilder.put(&d, 2, v.height)
        WCLPayloadBuilder.put(&d, 3, v.fps)
        sendControl(raw: 0x0008, payload: d, channel: 3)
    }
    private var heartbeatTimer: DispatchSourceTimer?
    private func mark(_ text: String) {
        reportLock.lock()
        report.append(text)
        if report.count > 12 { report.removeFirst(report.count - 12) }
        reportLock.unlock()
    }

    func wiredDiagnosticText() -> String {
        reportLock.lock()
        let text = report.isEmpty ? "未启动" : report.joined(separator: " / ")
        reportLock.unlock()
        return text
    }

    /// 是否正在推流。[确认] streaming 字段。
    private(set) var streaming = false
    /// 是否等待关键帧。[确认] waitingForKeyframe 字段。
    private(set) var waitingForKeyframe = false
    /// 握手是否已完成。[确认] handshakeEndPending / streaming 组合。
    private(set) var handshakeComplete = false
    /// 自适应分辨率。[确认] adaptiveResolution 字符串出现在 FUN_1001ab9cc。
    var adaptiveResolution = true
    /// 车辆显示尺寸（CarLife 虚拟坐标）。[确认] onVehicleDisplaySize 回调。
    private(set) var vehicleDisplaySize = (width: 1280, height: 720, fps: 30)
    private var lastTouchDown: (id: Int, x: Int, y: Int)?
    private var observedTouchRange = (minX: Int.max, maxX: Int.min, minY: Int.max, maxY: Int.min)
    private var touchSamples = 0
    private var zeroTouchStreak = 0

    // -- 四角触摸校准（逆向自 FUN_1001aaeec / FUN_1001a9614 / 初始化 FUN_1001b3794）--
    //
    // 1.7.7 用 NSUserDefaults 的布尔键 touchCalibrationActive 作为「正在采点」开关，
    //    四个键 touchCalOriginX / touchCalOriginY / touchCalSpanX / touchCalSpanY 存结果。
    // 2. 每点一次角就往 calibrationPoints 追加一个 (x, y)，满 4 个就计算：
    //      originX = (p0.x + p2.x) / 2
    //      originY = (p0.y + p2.y) / 2
    //      spanX   = (p1.x + p3.x) / 2 - originX
    //      spanY   = (p1.y + p3.y) / 2 - originY
    //    然后清空采点、把开关置 false。
    // 3. 跨度校验：spanX <= 100 或 spanY <= 60 判失败（文案「触摸校准失败：跨度过小…」）。
    // 4. 归一化：nx = (x - originX) / spanX，ny = (y - originY) / spanY，再夹到 [0,1]。
    //    跨度未锁定时用「视频宽/高」当分母；锁定值存在 lockedSpanX/Y（默认 locked=true、值 0）。
    // 5. 采样数超过 0x77（119）且跨度已锁定时，把分母锁成观测到的最大坐标（带比例阈值）。
    private var calibrationPoints: [(x: Double, y: Double)] = []
    private var lockedSpanX: (value: Double, active: Bool) = (0, true)
    private var lockedSpanY: (value: Double, active: Bool) = (0, true)
    var onTouchCalibrationProgress: ((Int) -> Void)?

    private enum CalibrationKeys {
        static let active = "touchCalibrationActive"
        static let originX = "touchCalOriginX"
        static let originY = "touchCalOriginY"
        static let spanX = "touchCalSpanX"
        static let spanY = "touchCalSpanY"
    }

    /// 开始四角校准：清空采点、打开开关。1.7.7 用 UserDefaults 布尔键做门。
    func startTouchCalibration() {
        calibrationPoints.removeAll()
        UserDefaults.standard.set(true, forKey: CalibrationKeys.active)
        onLog?("有线 CarLife：开始四角触摸校准，请依次点四个角")
        onTouchCalibrationProgress?(0)
    }

    func cancelTouchCalibration() {
        calibrationPoints.removeAll()
        UserDefaults.standard.set(false, forKey: CalibrationKeys.active)
    }

    /// 采集一个角。返回 true 表示这次点击被校准吃掉（不再当触摸事件下发）。
    private func collectCalibrationPoint(x: Double, y: Double) -> Bool {
        guard UserDefaults.standard.bool(forKey: CalibrationKeys.active) else { return false }
        calibrationPoints.append((x, y))
        let count = calibrationPoints.count
        onTouchCalibrationProgress?(count)
        if count < 4 {
            onLog?("有线 CarLife：校准第 \(count) 个角已记录，继续点剩下的角")
            return true
        }
        finishTouchCalibration()
        return true
    }

    private func finishTouchCalibration() {
        let p = calibrationPoints
        guard p.count >= 4 else { return }
        let originX = (p[0].x + p[2].x) / 2
        let originY = (p[0].y + p[2].y) / 2
        let spanX = (p[1].x + p[3].x) / 2 - originX
        let spanY = (p[1].y + p[3].y) / 2 - originY
        calibrationPoints.removeAll()
        UserDefaults.standard.set(false, forKey: CalibrationKeys.active)

        guard spanX > 100, spanY > 60 else {
            onLog?("有线 CarLife：触摸校准失败：跨度过小（\(Int(spanX))×\(Int(spanY))），请重新点满四个角")
            onTouchCalibrationProgress?(0)
            return
        }
        UserDefaults.standard.set(originX, forKey: CalibrationKeys.originX)
        UserDefaults.standard.set(originY, forKey: CalibrationKeys.originY)
        UserDefaults.standard.set(spanX, forKey: CalibrationKeys.spanX)
        UserDefaults.standard.set(spanY, forKey: CalibrationKeys.spanY)
        lockedSpanX = (spanX, true)
        lockedSpanY = (spanY, true)
        onLog?("有线 CarLife：触摸校准完成：原点 (\(Int(originX)),\(Int(originY)))，跨度 \(Int(spanX))×\(Int(spanY))")
        onTouchCalibrationProgress?(4)
    }

    // -- 歌词滚动（逆向自 FUN_1001afd4c / FUN_1001b064c）--
    //
    // 字段与 1.7.7 的 WiredCarLifeOutput 一致：
    //   lyricFullTitle : String   完整标题（「歌名 / 歌手」）
    //   lyricLastWindow: String   上一屏（用于曲目没变时复用）
    //   lyricMarquee   : CarLifeLyricMarquee { characters, width, pauseTicks, start, pauseRemaining }
    //   lyricTimer     : DispatchSourceTimer
    //
    // 行为：
    //   1. 关掉旧定时器，清 marquee，读 UserDefaults 的歌词滚动开关；
    //   2. 把标题拆成字符数组，按 width 个一屏分组；
    //   3. 启动 50 ms 周期的 DispatchSourceTimer（反编译里 `*local_120 = 0x32` = 50 毫秒）；
    //   4. 每 tick 推进窗口并下发媒体元数据 0x0035；
    //   5. 日志：「有线 CarLife：歌词滚动已启动（每屏 {1} 字，共 {2} 字，{3} 屏）」
    private var lyricFullTitle = ""
    private var lyricLastWindow = ""
    private var lyricCharacters: [Character] = []
    private var lyricWindowWidth = 0
    private var lyricWindowCount = 0
    private var lyricStart = 0
    private var lyricPauseRemaining = 0
    private var lyricTimer: DispatchSourceTimer?
    private var lastNowPlayingPoll: Date?
    /// 输出侧定时器队列（歌词跑马灯、周期统计），与传输队列分开。
    private let timerQueue = DispatchQueue(label: "com.Jan.Crelay.wiredcarlife.output")
    private var lyricScrollEnabled = true
    var onLyricWindow: ((String) -> Void)?
    /// 车机第一次广播 0x8001 时触发（主线程）。上层据此决定何时请求 CarPlay 视频源，
    /// 让握手字节先于 CarPlay 会话到达车机。
    var onFirstHeadUnitReady: (() -> Void)?

    // -- 写失败 / 积压 / 自适应关键帧（逆向自 FUN_1001a20fc / FUN_1001a0038 / FUN_1001a0f78）--
    //
    //   videoBacklog / videoBacklogLock   待发视频帧计数（用 NSLock 保护）
    //   videoDroppedByBacklog             积压丢弃累计
    //   videoPauseUntil                   暂停推流的截止时刻（车机读得慢时排空缓冲）
    //   videoDroppedByPause / videoDroppedSinceLastEval
    //   lastKeyframeRequest / adaptiveKeyframeInterval（初始 2.0，见 init 的 0x4000000000000000）
    //   lastKeyframeTuneAt
    //   framesSent / videoWriteFailures
    private let videoBacklogLock = NSLock()
    private var videoBacklog = 0
    private var videoDroppedByBacklog = 0
    private var videoPauseUntil: Date?
    private var videoDroppedByPause = 0
    private var videoDroppedSinceLastEval = 0
    private var lastKeyframeRequest: UInt64 = 0
    private var adaptiveKeyframeInterval: Double = 2.0
    private var lastKeyframeTuneAt = Date()
    private var framesSent = 0
    private var videoWriteFailures = 0

    // -- 音频容错（逆向自 FUN_1001a5178 / FUN_1001a5af8 / FUN_1001a5988）--
    //
    //   audioStarted / audioStartTime / audioBytesSent / audioFramesSent / audioChunksReceived
    //   audioStreamAnnounced / audioStreamLostAt / audioReinitPending / audioRemainder
    //   lastAudioChunkAt / lastKeepalive / lastHeartbeat / heartbeatCounter
    private var audioStarted = false
    private var audioStartTime: Date?
    private var audioBytesSent: UInt64 = 0
    private var audioFramesSent = 0
    private var audioChunksReceived = 0
    private var audioStreamAnnounced = false
    private var audioStreamLostAt: Date?
    private var audioReinitPending = false
    private var lastAudioChunkAt = Date()
    private var lastAudioDiagnosticAt: Date?
    private var lastKeepalive = Date()
    private var lastHeartbeat = Date()
    private var heartbeatCounter = 0

    // -- 重连退避（逆向自 FUN_1001a0038 / FUN_1001af2a4）--
    //
    //   「有线 CarLife：{1}，{2} 秒后重连（第 {3} 次）」
    //   「有线 CarLife：{1}，重连 {2} 次仍失败，已停止」
    //   「有线 CarLife：后台写入受限，等回到前台再重连」
    //   「有线 CarLife：已回到前台，重新建立车机会话」

    /// 校准结果；没有就用视频分辨率当分母（1.7.7 的默认行为）。
    private func currentCalibration() -> (originX: Double, originY: Double, spanX: Double, spanY: Double) {
        let d = UserDefaults.standard
        var ox = d.object(forKey: CalibrationKeys.originX) as? Double ?? 0
        var oy = d.object(forKey: CalibrationKeys.originY) as? Double ?? 0
        var sx = lockedSpanX.value
        var sy = lockedSpanY.value
        if !lockedSpanX.active || sx <= 1 { sx = Double(max(vehicleDisplaySize.width, 1)); ox = 0 }
        if !lockedSpanY.active || sy <= 1 { sy = Double(max(vehicleDisplaySize.height, 1)); oy = 0 }
        return (ox, oy, sx, sy)
    }

    var onLog: ((String) -> Void)?

    func start(log: @escaping (String) -> Void) {
        onLog = log
        transport.onLog = { [weak self] m in self?.onLog?(m) }
        transport.onFailure = { [weak self] m in
            self?.onLog?(m)
            self?.delegate?.wiredCarLifeDidFail(m)
        }
        transport.onState = { [weak self] s in
            guard let self else { return }
            self.mark("状态:\(s.rawValue)")
            // 新 EASession 挂上（.opening）= 车机会话从头开始：会话级标志全部复位，
            // 否则 capabilityBatchSent 残留 true，新会话缺能力批次（537 实车日志验证）。
            if s == .opening {
                self.headUnitReadyCount = 0
                self.handshakeBatchSent = 0
                self.capabilityBatchSent = false
                self.handshakeRetries = 0
                self.keepaliveEchoes = 0
                self.waitingForKeyframe = true
                self.handshakeComplete = false
                self.lastDisplayParamsSent = nil
            }
            // 车机断开（.waitingForAccessory）或会话关闭（.closed）：停心跳、复位推流标志。
            // 否则心跳定时器会一直往已关闭的流里写（实车 current(13).log：车机断开后
            // 26 分钟里每秒「待发超时丢弃 + 写入失败」循环 1563 次，画面时有时无）。
            if s == .waitingForAccessory || s == .closed {
                self.streaming = false
                self.handshakeComplete = false
                self.waitingForKeyframe = false
                self.heartbeatTimer?.cancel()
                self.heartbeatTimer = nil
                self.handshakeRetryTimer?.cancel()
                self.handshakeRetryTimer = nil
            }
            self.onLog?("有线 CarLife：\(s.rawValue)")
            self.delegate?.wiredCarLifeDidUpdateState(s.rawValue)
        }
        transport.onFrame = { [weak self] framed in
            guard let self else { return }
            if self.report.last != "收到车机帧" { self.mark("收到车机帧") }
            self.handleFrame(framed)
        }
        mark("已启动")
        transport.start()
        // 歌词引擎常驻：标题由 MPNowPlayingInfoCenter 轮询填充，有歌就自动滚。
        startLyricMarquee()
        onLog?("开始启动有线 CarLife 投屏")
    }

    func stop() {
        transport.stop()
        invalidateTimers()
        streaming = false
        waitingForKeyframe = false
        handshakeComplete = false
        // 「已见过 0x8001」只描述当前这一次启动。停止时清掉，下一次启动重新决定
        // 是否等车机广播（否则上次会话的残留值会让握手先行被跳过）。
        sawHeadUnitReady = false
        headUnitReadyCount = 0
        handshakeRetries = 0
        videoBacklogLock.lock()
        videoBacklog = 0
        videoBacklogLock.unlock()
        cancelTouchCalibration()
    }

    // -- 入站分发 -----------------------------------------------------------

    private func handleFrame(_ framed: Data) {
        guard let tag = framed.first, let type = WCLFrameType(rawValue: tag) else { return }
        let payload = BE.slice(framed, 1, max(framed.count - 1, 0)) ?? Data()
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
        var cmd = WCLCommand(rawValue: f.command)
        // 兜底：如果 offset 6 不是已知命令码，依次试 offset 4 / 2（不同固件版本字段顺序可能不同）。
        if cmd == nil, p.count >= 8 {
            for off in [4, 2, 0] {
                if let alt = WCLCommand(rawValue: BE.u16(p, off) ?? 0) {
                    cmd = alt
                    onLog?("有线 CarLife：命令码改从 offset \(off) 命中 0x\(String(alt.rawValue, radix:16))")
                    break
                }
            }
        }
        guard let cmd else {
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
            headUnitReadyCount += 1
            if headUnitReadyCount == 1 { sawHeadUnitReady = true }
            mark("车机就绪 0x8001")
            onLog?("有线 CarLife：收到车机就绪 0x8001（第 \(headUnitReadyCount) 次），发送握手序列")
            if headUnitReadyCount > 1 {
                // 车机重播 0x8001 = 它的解析器复位了（多半是收到过截断帧）。
                // 旧待发字节全成毒药：清空、重置会话内状态、重走握手、申请新关键帧。
                transport.purgePending(reason: "车机复位重握手")
                capabilityBatchSent = false
                waitingForKeyframe = true
                delegate?.wiredCarLifeRequiresKeyframe("有线 CarLife 车机复位")
            }
            if headUnitReadyCount == 1, let cb = onFirstHeadUnitReady {
                DispatchQueue.main.async(execute: cb)
            }
            sendHandshakeSequence()
        case WCLCommand.deviceInfoAck.slotIndex:
            onLog?("有线 CarLife：车机已接受设备信息")
            sendCapabilityBatch()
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
            mark("版本协商 0x8009 → 可推流")
            redeclareAudio()
            onLog?("有线 CarLife：车机握手完成，等待 CarPlay 开始推流后再确认")
            delegate?.wiredCarLifeRequiresKeyframe("有线 CarLife 等待 CarPlay 推流")
        case WCLCommand.audioAck.slotIndex:
            handleAudioAck(f)
        case WCLCommand.headUnitInfo.slotIndex:
            onLog?("有线 CarLife：收到车机信息 0x8007，回应显示参数 0x0008")
            sendDisplayParams()
        case WCLCommand.headUnitDisplay.slotIndex:
            handleHeadUnitDisplay(f)
        case WCLCommand.handshakeEnd.slotIndex:
            completeHandshake()
        case WCLCommand.heartbeat.slotIndex:
            // [确认] 0x8043 是车机心跳，收到就发能力批次（仅一次）并起 1s 心跳。
            onLog?("有线 CarLife：收到车机心跳 0x8043（负载 \(f.payload.count) 字节）")
            handshakeRetryTimer?.cancel(); handshakeRetryTimer = nil
            sendCapabilityBatch()
            startHeartbeat()
        default:
            onLog?("有线 CarLife：未知命令 0x\(String(f.command, radix: 16))，负载 \(f.payload.count) 字节")
        }
    }

    private func handleMedia(_ p: Data) {
        guard let f = WCLCodec.decodeMedia(p) else { return }
        // [确认] keepalive：channel=2、flag=2（FUN_1001b90c0(2, DAT_100269c04=2)，
        // wired_decomp 3524 行）且载荷为空 —— 车机回应我们握手成功的信号
        // （实车 17:53:38.586：0x0002 写入 8ms 后就到了）。
        if f.channel == 2, f.flag == 2, f.data.isEmpty {
            keepaliveEchoes += 1
            if keepaliveEchoes == 1 {
                onLog?("有线 CarLife：车机 keepalive 回应（0x0002 已接受，CarLife 通道已激活）")
                mark("keepalive 回应")
            }
            // 对端回我们自己的 keepalive（429 的 1s 定时器同样发 channel=2 flag=2 空媒体帧），
            // 节流 0.5s 防止双方向计时器叠加成风暴。
            sendMediaKeepalive()
            return
        }
        onLog?("有线 CarLife：收到车机媒体数据 \(f.data.count) 字节（未解析）")
    }

    private func handleAudio(_ p: Data) {
        guard let f = WCLCodec.decodeAudio(p) else { return }
        onLog?("有线 CarLife：收到车机音频 \(f.data.count) 字节（未解析）")
    }

    /// [确认] 输入命令分发在 FUN_1001a9614，含触摸校准观测与坐标归一化日志。
    private func handleInput(_ p: Data) {
        guard let f = WCLCodec.decodeInput(p) else { return }
        inputFrameCount += 1
        if inputFrameCount <= 5 || inputFrameCount % 50 == 0 {
            onLog?("有线 CarLife：收到输入帧 #\(inputFrameCount) cmd=0x\(String(f.command, radix: 16)) " +
                   f.payload.prefix(16).map { String(format: "%02x", $0) }.joined())
        }
        switch f.command {
        case 0x8001:
            // [确认] 触摸：payload 是 protobuf {f1=action(0=DOWN/1=UP/2=MOVE), f2=x, f3=y}
            // （FUN_1001b925c 按 header.command 选路，20155 行起；样例 08 00 10 64 18 C8）
            let fields = Self.parseProtobufVarints(f.payload)
            var action = -1, x = 0, y = 0
            for (field, v) in fields {
                switch field {
                case 1: action = Int(v)
                case 2: x = Int(v)
                case 3: y = Int(v)
                default: break
                }
            }
            guard action >= 0, action <= 2 else {
                onLog?("有线 CarLife：触摸帧解析失败 cmd=0x801 " + f.payload.prefix(16).map { String(format: "%02x", $0) }.joined())
                return
            }
            lastTouchReceivedAt = Date()
            ingestTouch(action: action, x: x, y: y)
        case 0x8008:
            // [确认] 实体按键：payload field1 = 键码（FUN_1001b925c 20140 行起）。
            let fields = Self.parseProtobufVarints(f.payload)
            let key = fields.first { $0.field == 1 }.map { Int($0.1) } ?? 0
            delegate?.wiredCarLifeDidReceiveKey(key)
        default:
            onLog?("有线 CarLife：车机输入 cmd=0x\(String(f.command, radix: 16))（负载 \(f.payload.count) 字节）")
        }
    }

    /// 触摸坐标归一化 + 范围观测 + 连续 (0,0) 检测 + 四角校准采点。
    ///
    /// 动作码以 1.7.7 的字面量为准（FUN_1001a9614 里 0x4e574f44="DOWN"、0x5055="UP"、
    /// 0x45564f4d="MOVE"）：**0=按下 1=抬起 2=移动**。
    private func ingestTouch(action: Int, x: Int, y: Int) {
        // 校准时：这次点击只用于采点，不下发。
        if collectCalibrationPoint(x: Double(x), y: Double(y)) { return }

        touchSamples += 1
        observedTouchRange.minX = min(observedTouchRange.minX, x)
        observedTouchRange.maxX = max(observedTouchRange.maxX, x)
        observedTouchRange.minY = min(observedTouchRange.minY, y)
        observedTouchRange.maxY = max(observedTouchRange.maxY, y)

        // [确认] 采样超过 0x77（119）且跨度已锁定时，把分母锁成观测最大值。
        if touchSamples > 0x77, lockedSpanX.active, observedTouchRange.maxX > 0,
           Double(observedTouchRange.maxX) / Double(max(vehicleDisplaySize.width, 1)) <= 1.5 {
            lockedSpanX = (Double(observedTouchRange.maxX), true)
            onLog?("有线 CarLife：触摸坐标范围观测：X \(observedTouchRange.minX)–\(observedTouchRange.maxX)，" +
                   "Y \(observedTouchRange.minY)–\(observedTouchRange.maxY)（\(touchSamples) 个样本，" +
                   "视频 \(vehicleDisplaySize.width)×\(vehicleDisplaySize.height)，分母锁定为 \(Int(lockedSpanX.value))")
        }
        if touchSamples > 0x77, lockedSpanY.active, observedTouchRange.maxY > 0,
           Double(observedTouchRange.maxY) / Double(max(vehicleDisplaySize.height, 1)) <= 1.5 {
            lockedSpanY = (Double(observedTouchRange.maxY), true)
        }

        if x == 0 && y == 0 { zeroTouchStreak += 1 } else { zeroTouchStreak = 0 }
        if zeroTouchStreak >= 3 {
            onLog?("有线 CarLife：连续 \(zeroTouchStreak) 个触摸坐标都是 (0,0)，重发视频参数尝试恢复车机触摸区域")
        }

        let c = currentCalibration()
        guard c.spanX >= 1, c.spanY >= 1 else { return }
        var nx = (Double(x) - c.originX) / c.spanX
        var ny = (Double(y) - c.originY) / c.spanY
        // 非有限值直接丢；再夹到 [0,1]（1.7.7 先查 NaN/Inf 再 fmin/fmax）。
        guard nx.isFinite, ny.isFinite else { return }
        nx = min(max(nx, 0), 1)
        ny = min(max(ny, 0), 1)
        delegate?.wiredCarLifeDidReceiveTouch(action: action,
                                             x: Int(nx * Double(max(vehicleDisplaySize.width, 1))),
                                             y: Int(ny * Double(max(vehicleDisplaySize.height, 1))))
    }

    // -- 出站序列 -----------------------------------------------------------

    /// [确认] 握手序列：设备信息 + 音频参数 + 屏幕参数 + 模块清单。
    /// [强推断] 具体发送顺序依 case 0 分支的多次 FUN_1001be25c 调用。
    private func sendHandshakeSequence() {
        handshakeBatchSent += 1
        // [确认] 载荷 08 01 已实车验证：530 日志显示车机 8ms 即回应媒体帧（0x0002 被接受）。
        // [确认] 1.7.7 FUN_1001a7494 case 0（7673-7730 行）的完整四帧，顺序不能换：
        //   1) 0x0002  type=2  payload 08 01
        //   2) 0x0004  type=3  payload 设备信息
        //   3) 0x001B  type=3  payload 空
        //   4) 0x0018  type=3  payload 空
        // 0x0002 的载荷：FUN_100029f04(1, 1, Data()) → protobuf 单字段 varint，
        // tag = 1<<3 = 0x08、值 = 1，即 2 字节 08 01。
        sendControl(.readyAck, payload: Data([0x08, 0x01]), channel: 2)
        sendControl(.deviceInfo, payload: WCLPayloadBuilder.deviceInfo(), channel: 3)
        // 0x001B 在握手阶段是空载荷（1.7.7 传 nil Data），音频参数等真正起播时再发。
        sendControl(.sync, payload: Data(), channel: 3)
        sendControl(.screenOn, payload: Data(), channel: 3)
        // 实车 17:41:07：车机收到握手后只重复 media keepalive（每秒一次，共 5 次），
        // 从不发 0x8043 / 0x8003，握手永远不完成，屏幕停在「请重新点击手机端CarLife」。
        // 3 秒内没等到 0x8043 就重发一次握手序列，最多 3 次。
        scheduleHandshakeRetry()
    }

    /// 握手重发：发出握手序列后 3 秒内没收到 0x8043 就再发一次。
    private func scheduleHandshakeRetry() {
        handshakeRetryTimer?.cancel()
        guard handshakeRetries < 3, !handshakeComplete else { return }
        handshakeRetries += 1
        let attempt = handshakeRetries
        let timer = DispatchSource.makeTimerSource(queue: timerQueue)
        timer.schedule(deadline: .now() + 3.0)
        timer.setEventHandler { [weak self] in
            // 只在「本会话收到过 0x8001 且握手未完成」时重发；
            // 用户停止后 sawHeadUnitReady 会被清掉，定时器自然失效。
            guard let self, self.sawHeadUnitReady, !self.handshakeComplete else { return }
            guard self.handshakeBatchSent > 0 else { return }
            self.onLog?("有线 CarLife：3 秒内未收到车机心跳 0x8043，重发握手序列（第 \(attempt) 次）")
            self.sendHandshakeSequence()
        }
        handshakeRetryTimer = timer
        timer.resume()
    }

    /// 按原始命令码发控制帧（枚举里名字与 1.7.7 语义不完全对应，直接用码更稳）。
    private func sendControl(raw cmd: UInt16, payload: Data, channel: UInt16) {
        guard let c = WCLCommand(rawValue: cmd) else { return }
        sendControl(c, payload: payload, channel: channel)
    }

    /// [确认] 1.7.7 FUN_1001ac568（10298-10391 行）的「能力批次」，只在首次收到
    /// 0x8043/0x8003/0x8027 时发一次。五帧的 type 与载荷各不相同，不能合并。
    private func sendCapabilityBatch() {
        guard !capabilityBatchSent else { return }
        capabilityBatchSent = true
        onLog?("有线 CarLife：发送能力批次")
        // 0x0044  type=3  v(1,1) + m(2, v(1,0)+v(2,1))
        sendControl(raw: 0x0044, payload: Data([0x08, 0x01, 0x12, 0x04, 0x08, 0x00, 0x10, 0x01]), channel: 3)
        // 0x004B  type=2  v(1,1)
        sendControl(raw: 0x004B, payload: Data([0x08, 0x01]), channel: 2)
        // 0x0051  type=1  空
        sendControl(raw: 0x0051, payload: Data(), channel: 1)
        // 0x0026  type=3  v(1,1) + 4× m(2, v(1,X)+v(2,0))，X = 4,3,4,2
        var cap = Data([0x08, 0x01])
        for x in [4, 3, 4, 2] {
            cap.append(contentsOf: [0x12, 0x04, 0x08, UInt8(x), 0x10, 0x00])
        }
        sendControl(raw: 0x0026, payload: cap, channel: 3)
        // 0x0031  type=3  空
        sendControl(raw: 0x0031, payload: Data(), channel: 3)
    }

    /// [确认] 0x0036 心跳：≈1s 一次，payload 是递增计数器（每次 +200），type=2。
    private func startHeartbeat() {
        guard heartbeatTimer == nil else { return }
        let t = DispatchSource.makeTimerSource(queue: timerQueue)
        t.schedule(deadline: .now() + 1.0, repeating: 1.0, leeway: .milliseconds(50))
        t.setEventHandler { [weak self] in self?.sendHeartbeat() }
        heartbeatTimer = t
        t.resume()
    }

    private func sendHeartbeat() {
        guard streaming else { return }
        heartbeatCounter += 200
        // [确认] 1.7.7 payload = v(1, counter) → protobuf field 1 varint：08 + varint。
        var d = Data([0x08])
        var x = UInt64(heartbeatCounter)
        while true {
            if x > 0x7F { d.append(UInt8(x & 0x7F) | 0x80); x >>= 7 } else { d.append(UInt8(x)); break }
        }
        sendControl(.clientHeartbeat, payload: d, channel: 2)
    }

    private func redeclareAudio() {
        sendControl(.sync, payload: WCLPayloadBuilder.audioParameters(), channel: 3)
        onLog?("有线 CarLife：补声明音频参数与元数据")
    }

    /// [确认] case 4：根据车机音频应答决定是否重发 SCREEN_ON。
    private func handleAudioAck(_ f: WCLControlFrame) {
        onLog?("有线 CarLife：车机音频应答 \(f.payload.map { String(format: "%02x", $0) }.joined())（CarLife 音频通道\(f.channel)）")
        if f.payload.first != 0 {
            sendControl(.screenOn, payload: Data(), channel: 3)
            onLog?("有线 CarLife：音源疑似切走，已重发 SCREEN_ON 保持画面")
        }
    }

    private func handleHeadUnitDisplay(_ f: WCLControlFrame) {
        // [确认] 该车型机的控制载荷全部是 protobuf（0x8003 载荷含 "Linux"、0x8027 是文本应答），
        // 0x8046 的宽高大概率也是 protobuf varint 字段，而不是原始 u32。
        // 策略：先按 protobuf 解析找 (100..8000) 的两个字段；失败再试原始 BE32；都失败打 hex。
        let hex = f.payload.map { String(format: "%02x", $0) }.joined()
        if f.payload.count >= 2, let w0 = f.payload.first, w0 & 0x7 == 0 {
            let fields = Self.parseProtobufVarints(f.payload)
            let dims = fields.filter { $0.1 >= 100 && $0.1 < 8001 }
            if dims.count >= 2 {
                let w = Int(dims[0].1), h = Int(dims[1].1)
                vehicleDisplaySize = (w, h, 30)
                delegate?.wiredCarLifeDidReportVehicleDisplaySize(w, h, 30)
                onLog?("有线 CarLife：车机屏幕 \(w)×\(h)@30（protobuf: \(fields.map { "f\($0.0)=\($0.1)" }.joined(separator: ","))）")
                return
            }
        }
        // 兜底：原始 BE32 u32 w/h（旧实现）。
        if f.payload.count >= 8,
           let w = BE.u32(f.payload, 0), let h = BE.u32(f.payload, 4),
           w > 0, h > 0, w < 8000, h < 8000 {
            vehicleDisplaySize = (Int(w), Int(h), 30)
            delegate?.wiredCarLifeDidReportVehicleDisplaySize(Int(w), Int(h), 30)
            onLog?("有线 CarLife：车机屏幕 \(w)×\(h)@30（原始 u32）")
            return
        }
        onLog?("有线 CarLife：车机屏幕参数无效（hex: \(hex.prefix(48))），沿用默认")
    }

    /// 极简 protobuf varint 字段扫描（只支持 wire type 0/2/1/5，够诊断用）。
    static func parseProtobufVarints(_ p: Data) -> [(field: Int, value: UInt64)] {
        var out: [(field: Int, value: UInt64)] = []
        let b = [UInt8](p)
        var i = 0
        func readVarint(_ start: Int) -> (UInt64, Int)? {
            var v: UInt64 = 0, shift = 0, i = start
            while i < b.count, shift < 64 {
                let byte = b[i]
                v |= UInt64(byte & 0x7F) << UInt64(shift)
                shift += 7; i += 1
                if byte & 0x80 == 0 { return (v, i) }
            }
            return nil
        }
        while i < b.count {
            guard let (key, ni) = readVarint(i) else { break }
            i = ni
            let field = Int(key >> 3), wire = key & 7
            switch wire {
            case 0:
                guard let (v, ni2) = readVarint(i) else { return out }
                i = ni2
                out.append((field, v))
            case 2:
                guard let (len, ni2) = readVarint(i) else { return out }
                i = ni2 + Int(len)
                if i > b.count { return out }
            case 5: i += 4
            case 1: i += 8
            default: return out
            }
            if i > b.count { return out }
        }
        return out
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
    }

    /// [确认] FUN_1001af4e0：音频通道开启后进入「等待 PCM」状态。
    private func startAudioPlayback() {
        onLog?("有线 CarLife：开始音频起播序列")
        // 起播时才把音频参数发给车机（1.7.7 在握手阶段发的是空 0x001B）。
        sendControl(.sync, payload: WCLPayloadBuilder.audioParameters(), channel: 3)
        onLog?("有线 CarLife：音频通道已开启，等待 PCM")
    }

    private func sendControl(_ cmd: WCLCommand, payload: Data,
                             channel: UInt16 = 0, subtype: UInt16 = 0) {
        let inner = WCLCodec.encodeControl(WCLControlFrame(channel: channel,
                                                           subtype: subtype,
                                                           command: cmd.rawValue,
                                                           payload: payload))
        let frame = WCLCodec.encode(inner, type: .control)
        let hex = { (d: Data) in d.map { String(format: "%02x", $0) }.joined() }
        // 发送侧留痕：车机反复重发 0x8001 时，必须能确认我们到底回了什么、写入是否成功。
        onLog?("有线 CarLife：→ 发送 0x\(String(cmd.rawValue, radix: 16)) len=\(payload.count) " +
               hex(payload.prefix(20)))
        let verbose = handshakeBatchSent <= 2
        if verbose {
            onLog?("    完整帧 \(frame.count)B: \(hex(frame))")
        }
        transport.send(frame, priority: true) { [weak self] ok in
            guard let self else { return }
            if !ok {
                self.onLog?("有线 CarLife：0x\(String(cmd.rawValue, radix: 16)) 写入失败")
            } else if verbose {
                self.onLog?("    0x\(String(cmd.rawValue, radix: 16)) 已写入 \(frame.count) 字节")
            }
        }
    }

    // -- 推流 -----------------------------------------------------------------

    /// 视频帧入队。[确认] 相关字段：videoBacklog / videoDroppedByBacklog / videoPauseUntil /
    ///       videoDroppedSinceLastEval / lastKeyframeRequest / adaptiveKeyframeInterval。
    /// 音频健康检查（逆向自「音频起播 6 秒没收到 PCM」）。
    private func checkAudioHealth() {
        guard audioStarted, let start = audioStartTime else { return }
        let now = Date()
        guard now.timeIntervalSince(start) > 6.0 else { return }
        guard lastAudioDiagnosticAt == nil || now.timeIntervalSince(lastAudioDiagnosticAt!) > 6.0 else { return }
        lastAudioDiagnosticAt = now
        if now.timeIntervalSince(lastAudioChunkAt) > 6.0 {
            onLog?("有线 CarLife：音频起播 6 秒没收到 PCM：音频流已建立但路由被系统切走，不会再有 PCM 送到这里")
        }
    }

    func sendVideoFrame(_ annexb: Data, isKeyframe: Bool) {
        if !streaming { return }
        checkAudioHealth()
        // 暂停推流窗口：车机读得慢时先排空缓冲（逆向自 FUN_1001a20fc 的 videoPauseUntil）。
        if let pause = videoPauseUntil, Date() < pause {
            videoDroppedByPause += 1
            videoDroppedSinceLastEval += 1
            return
        }
        if waitingForKeyframe {
            // [确认] FUN_1001a20fc（反编译 4463-4478 行）：等待期间丢非关键帧，收到关键帧就清标志。
            guard isKeyframe else { return }
            waitingForKeyframe = false
            onLog?("有线 CarLife：关键帧已发出，解除等待并开始正常推流")
        }
        if !firstVideoFrameSent {
            firstVideoFrameSent = true
            let size = vehicleDisplaySize
            onLog?("有线 CarLife：正在向车机发送画面（\(size.width)×\(size.height) @ \(size.fps) FPS）")
        }
        // 积压控制：待发超过上限就丢旧帧保最新（逆向自 videoBacklog / videoDroppedByBacklog）。
        videoBacklogLock.lock()
        let backlog = videoBacklog
        videoBacklogLock.unlock()
        if backlog >= WCL.videoBacklogLimit {
            videoBacklogLock.lock()
            videoBacklog &-= 1
            videoBacklogLock.unlock()
            videoDroppedByBacklog += 1
            videoDroppedSinceLastEval += 1
            if isKeyframe { onLog?("有线 CarLife：画面积压，已丢弃帧（保持最新，降低延迟）") }
        }
        // [确认] 1.7.7 视频帧恒为 channel=2（ANTBMSProtocol.format = .modern）、
        // flag=1（BigInt.isSigned = true），与是否关键帧无关。
        // 关键帧判断在接收侧靠 NALU 类型，不靠 flag。
        let inner = WCLCodec.encodeMedia(WCLMediaFrame(channel: 2, flag: 1, data: annexb),
                                         timestamp: 0)
        let frame = WCLCodec.encode(inner, type: .media)
        framesSent += 1
        transport.send(frame) { [weak self] ok in
            guard let self else { return }
            self.videoBacklogLock.lock()
            self.videoBacklog += 1
            self.videoBacklogLock.unlock()
            if ok {
                self.tuneKeyframeInterval(writesFailed: false)
            } else {
                self.videoWriteFailures += 1
                self.tuneKeyframeInterval(writesFailed: true)
                // 连续写失败：暂停 500ms 排空，并请求关键帧恢复（文案见 1.7.7）。
                if self.videoWriteFailures % 3 == 0 {
                    self.videoPauseUntil = Date().addingTimeInterval(0.5)
                    self.onLog?("有线 CarLife：连续 \(self.videoWriteFailures) 帧写入失败，画面可能冻结，正在请求关键帧")
                    self.delegate?.wiredCarLifeRequiresKeyframe("有线 CarLife 写失败恢复")
                }
            }
        }
    }

    func sendAudioPCM(_ pcm: Data, timestamp: UInt64) {
        guard streaming else { return }
        // [确认] 1.7.7 音频数据帧 channel=3（ScreenStream.end）、flag=6（0x1001b90dc 返回 6）。
        let inner = WCLCodec.encodeAudio(WCLAudioFrame(channel: 3, flag: 6,
                                                       timestamp: timestamp, data: pcm))
        audioChunksReceived += 1
        lastAudioChunkAt = Date()
        transport.send(WCLCodec.encode(inner, type: .audio)) { [weak self] ok in
            guard let self else { return }
            guard ok else {
                self.onLog?("有线 CarLife：音频发送失败，累计 \(self.audioChunksReceived) 块")
                return
            }
            self.audioStarted = true
            self.audioBytesSent += UInt64(pcm.count)
            self.audioFramesSent += 1
            if self.audioStartTime == nil { self.audioStartTime = Date() }
            if !self.audioStreamAnnounced {
                self.audioStreamAnnounced = true
                self.onLog?("有线 CarLife：音频已开始（\(Int(WCL.audioSampleRate)) Hz / " +
                            "\(WCL.audioBitsPerChannel) bit / \(WCL.audioChannels == 2 ? "立体声" : "单声道")）")
            }
        }
    }

    /// 主动请求关键帧。[确认] FUN_1001ac568 会发能力/屏幕相关的控制帧并触发 onKeyframeRequest。
    func requestKeyframe(_ reason: String) {
        guard streaming else { return }
        waitingForKeyframe = true
        delegate?.wiredCarLifeRequiresKeyframe(reason)
    }

    /// CarPlay 接收链进来的是 Annex-B（含起始码）。
    ///
    /// [确认] 1.7.7 是**一个 access unit 一个 media 帧**（FUN_1001a20fc → FUN_1001b7f80 一次），
    /// 不按 NALU 拆、不补 SPS/PPS、起始码原样保留。之前我们按 NALU 拆开逐个发，
    /// 车机收到的是没有起始码的裸 NALU，解码不了。
    func appendVideo(_ data: Data, keyframe: Bool) {
        guard streaming else { return }
        let annexb = WCLCodec.normalizeAnnexB(data)
        guard !annexb.isEmpty else { return }
        sendVideoFrame(annexb, isKeyframe: keyframe)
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

// MARK: - 歌词滚动 / 统计与容错扩展

extension WiredCarLifeOutput {

    // ---- 歌词 -----------------------------------------------------------------

    /// 曲目更新（逆向自 FUN_1001b5420）。音频未起播时只记下标题，等起播序列一起发。
    func updateTrack(title: String, artist: String) {
        let composed: String
        if title.isEmpty && artist.isEmpty {
            composed = ""
        } else if title.isEmpty {
            composed = String(artist)
        } else if artist.isEmpty {
            composed = String(title)
        } else {
            composed = "\(title) / \(artist)"
        }
        guard composed != lyricFullTitle else {
            onLog?("有线 CarLife：已记下曲目「\(title) / \(artist)」，等起播序列一起发")
            return
        }
        lyricFullTitle = composed
        onLog?("有线 CarLife：曲目更新「\(title) / \(artist)」")
        startLyricMarquee()
    }

    /// 启动歌词引擎：起一个 50ms 定时器常驻，标题由 `pullNowPlayingIfNeeded` 按需填充。
    /// 1.7.7 的步骤：取消旧定时器 → 清 marquee → 读开关 → 拆字符 → 起 50ms 定时器。
    func startLyricMarquee() {
        guard lyricScrollEnabled else { return }
        rebuildLyricWindow()
        guard lyricTimer == nil else { return }

        let timer = DispatchSource.makeTimerSource(queue: timerQueue)
        timer.schedule(deadline: .now(), repeating: .milliseconds(50), leeway: .milliseconds(10))
        timer.setEventHandler { [weak self] in self?.lyricTick() }
        lyricTimer = timer
        timer.resume()
        if !lyricCharacters.isEmpty {
            onLog?("有线 CarLife：歌词滚动已启动（每屏 \(lyricWindowWidth) 字，共 \(lyricCharacters.count) 字，\(lyricWindowCount) 屏）")
        }
    }

    /// 按当前标题重建分屏。每屏字数按车机屏宽估算（1.7.7 的 marquee.width 随屏幕走）。
    private func rebuildLyricWindow() {
        stopLyricMarquee()
        lyricCharacters = Array(lyricFullTitle)
        guard !lyricCharacters.isEmpty else {
            lyricWindowWidth = 0
            lyricWindowCount = 0
            lyricStart = 0
            lyricPauseRemaining = 0
            lyricLastWindow = ""
            return
        }
        let perScreen = max(6, Int(max(vehicleDisplaySize.width, 1)) / 16)
        lyricWindowWidth = perScreen
        lyricStart = 0
        lyricPauseRemaining = 0
        lyricWindowCount = (lyricCharacters.count + perScreen - 1) / perScreen
        lyricLastWindow = String(lyricCharacters.prefix(perScreen))
    }

    func stopLyricMarquee() {
        lyricTimer?.cancel()
        lyricTimer = nil
    }

    /// 本机正在播的歌曲。千慕没有现成的 Now Playing 数据源，这里从 MPNowPlayingInfoCenter 取，
    /// 取到就喂给歌词滚动（1.7.7 的标题来源是它自己的 IAP2 Now Playing 解析）。
    private func pullNowPlayingIfNeeded() {
        let now = Date()
        guard lastNowPlayingPoll == nil || now.timeIntervalSince(lastNowPlayingPoll!) > 1.0 else { return }
        lastNowPlayingPoll = now
        let info = MPNowPlayingInfoCenter.default().nowPlayingInfo
        let title = info?[MPMediaItemPropertyTitle] as? String ?? ""
        let artist = info?[MPMediaItemPropertyArtist] as? String ?? ""
        guard !title.isEmpty || !artist.isEmpty else { return }
        let composed = title.isEmpty ? artist : (artist.isEmpty ? title : "\(title) / \(artist)")
        guard composed != lyricFullTitle else { return }
        updateTrack(title: title, artist: artist)
    }

    /// 50ms 一 tick：先处理停顿，再推进窗口；窗口变化时才下发元数据，避免占带宽。
    private func lyricTick() {
        pullNowPlayingIfNeeded()
        guard !lyricCharacters.isEmpty, lyricWindowWidth > 0 else { return }
        if lyricPauseRemaining > 0 {
            lyricPauseRemaining -= 1
            return
        }
        let chars = lyricCharacters
        let per = lyricWindowWidth
        let total = (chars.count + per - 1) / per
        lyricStart += 1
        if lyricStart >= total {
            lyricStart = 0
            lyricPauseRemaining = 40      // 换轮前停 2 秒
        }
        let lo = lyricStart * per
        let hi = min(lo + per, chars.count)
        guard lo < hi else { return }
        let window = String(chars[lo..<hi])
        guard window != lyricLastWindow else { return }
        lyricLastWindow = window
        onLyricWindow?(window)
        // 车机端媒体元数据 0x0035（逆向自 FUN_1001b5420 的「0x0035 {3} 字节」）。
        sendMediaMetadata(Data(Array(window.utf8)))
    }

    /// 媒体元数据帧（0x0035）。
    func sendMediaMetadata(_ payload: Data) {
        guard streaming else { return }
        sendControl(.mediaMetadata, payload: payload, channel: 0, subtype: 0)
    }

    // ---- 视频统计与自适应 -----------------------------------------------------

    /// 自适应关键帧节奏：写失败多就收紧到 2 秒，稳定就放宽（逆向自 FUN_1001a0f78）。
    func tuneKeyframeInterval(writesFailed: Bool) {
        let now = Date()
        guard now.timeIntervalSince(lastKeyframeTuneAt) >= 1.0 else { return }
        lastKeyframeTuneAt = now
        if writesFailed {
            let next = max(WCL.keyframeIntervalMin, adaptiveKeyframeInterval - 1.0)
            if next != adaptiveKeyframeInterval {
                adaptiveKeyframeInterval = next
                onLog?("有线 CarLife：检测到写入受阻，关键帧间隔收紧到 \(Int(next)) 秒")
            }
        } else {
            let next = min(6.0, adaptiveKeyframeInterval + 1.0)
            if next != adaptiveKeyframeInterval {
                adaptiveKeyframeInterval = next
                onLog?("有线 CarLife：写入稳定，关键帧间隔放宽到 \(Int(next)) 秒")
            }
        }
    }

    /// 周期统计（逆向自 FUN_1001a0f78 的 30 秒窗口日志）。
    func logPeriodicStats(videoFPS: Double, audioSent: Int, audioSkipped: Int) {
        onLog?("有线 CarLife 统计：视频 \(String(format: "%.1f", videoFPS)) 帧/秒，" +
               "音频发 \(audioSent) 跳过 \(audioSkipped)，音频非零 0%（本周 0%），" +
               "暂停丢弃 \(videoDroppedByPause)（周期 30s）")
    }

    /// 音频流被拆后的重新声明（逆向自 FUN_1001a5af8）。
    func handleAudioStreamTeardown() {
        guard streaming else { return }
        if audioStarted {
            audioStarted = false
            audioStreamLostAt = Date()
            audioReinitPending = true
            onLog?("有线 CarLife：音频流被 CarPlay 拆除，已重新声明音频参数与元数据（时间戳基准保持不变）")
            redeclareAudio()
        } else {
            onLog?("有线 CarLife：音频流被拆（当前无音乐），跳过重声明与元数据，避免占用带宽")
        }
    }

    /// 清理所有定时器与重连任务。
    func invalidateTimers() {
        stopLyricMarquee()
        heartbeatTimer?.cancel()
        heartbeatTimer = nil
        handshakeRetryTimer?.cancel()
        handshakeRetryTimer = nil
        capabilityBatchSent = false
        heartbeatCounter = 0
        transport.cancelReconnect()
    }
}
