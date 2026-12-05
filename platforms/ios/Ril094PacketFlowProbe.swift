import Foundation
import NetworkExtension
import Darwin

/// RIL-094 code-first probe (batch 2026-12-05): the public packetFlow batch
/// read/write experimental path that must eventually replace the private KVC
/// fd handoff of `RillanePacketTunnelProvider` (v1 architecture decision).
///
/// Experiment shape: echo plane driven by `ping 10.111.0.1` load — every
/// `readPackets` batch is turned into ICMP echo replies and written back via
/// `writePackets(_:withProtocols:)`, while a 1 Hz sampler appends throughput
/// and RSS rows to a CSV inside the App Group container. The measured-value
/// table lives in `platforms/ios/README.md` and stays blank until a signed
/// device runs it: **the iOS simulator does not load Network Extension
/// providers (D-PA-6), so every number below is a device-batch output**.
/// Swift sources in this repo get syntax-level review only (no macOS
/// toolchain on the Linux seat) — everything here is 待验.
///
/// Traffic contract (mirrors the fd baseline): still the `10.111.0.0/24`
/// test subnet only; global routing opens with the real proxy path (RIL-043
/// TunIngress), not here.
///
/// Cancellation: `cancel()` flips the flag and records a `cancel_requested`
/// CSV row; the read chain stops re-arming itself at the next completion and
/// writes a `cancel_drained` row — the device batch derives the cancellation
/// latency from the two timestamps.
final class Ril094ProbeEngine: NSObject {

    private let packetFlow: NEPacketTunnelFlow
    private let appGroupID: String

    /// Serial queue for the sampler timer; packetFlow callbacks arrive on the
    /// provider-internal queue, so shared state goes through `stateLock`.
    private let samplerQueue = DispatchQueue(label: "dev.rillane.ril094.sampler")
    private let stateLock = NSLock()

    private var cancelled = false
    /// Guards against arming two readPackets at once (one outstanding chain).
    private var readOutstanding = false
    private var rxWindowBytes = 0
    private var txWindowBytes = 0
    private var droppedPackets = 0
    private var cancelRequestedAtMs: Int64 = 0
    private var samplerTimer: DispatchSourceTimer?

    init(packetFlow: NEPacketTunnelFlow, appGroupID: String = "group.dev.rillane.shared") {
        self.packetFlow = packetFlow
        self.appGroupID = appGroupID
        super.init()
    }

    // MARK: - Lifecycle

    /// Starts the read chain and the 1 Hz sampler. Call only after
    /// `setTunnelNetworkSettings` completed — packetFlow is usable no earlier.
    func start() {
        NSLog("ril094: public batch probe start (echo plane, 10.111.0.0/24)")
        appendCsvRow(kind: "probe_start")
        startSampler()
        readNextBatch()
    }

    /// Cancels the probe: the in-flight `readPackets` completion is the drain
    /// point — the chain stops there and writes `cancel_drained`. The device
    /// batch measures cancellation latency as `cancel_drained.unix_ms -
    /// cancel_requested.unix_ms`.
    func cancel() {
        stateLock.lock()
        let first = !cancelled
        cancelled = true
        stateLock.unlock()
        guard first else { return }
        cancelRequestedAtMs = currentUnixMs()
        appendCsvRow(kind: "cancel_requested")
        NSLog("ril094: cancel requested")
    }

    private func readNextBatch() {
        stateLock.lock()
        if cancelled || readOutstanding {
            stateLock.unlock()
            return
        }
        readOutstanding = true
        stateLock.unlock()

        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self = self else { return }
            self.stateLock.lock()
            self.readOutstanding = false
            let wasCancelled = self.cancelled
            self.stateLock.unlock()
            if wasCancelled {
                // Drain point reached: the chain stops re-arming here.
                self.appendCsvRow(kind: "cancel_drained")
                return
            }
            self.processBatch(packets: packets, protocols: protocols)
            self.readNextBatch()
        }
    }

    // MARK: - Batch processing (read -> echo reply -> write)

    private func processBatch(packets: [Data], protocols: [NSNumber]) {
        var replies: [Data] = []
        var replyProtocols: [NSNumber] = []
        for packet in packets {
            stateLock.lock()
            rxWindowBytes += packet.count
            stateLock.unlock()
            guard let reply = Self.icmpEchoReply(packet: packet) else {
                stateLock.lock()
                droppedPackets += 1
                stateLock.unlock()
                continue
            }
            guard let family = Self.protocolFamily(for: packet) else {
                stateLock.lock()
                droppedPackets += 1
                stateLock.unlock()
                continue
            }
            replies.append(reply)
            replyProtocols.append(family)
        }
        guard !replies.isEmpty else { return }
        stateLock.lock()
        txWindowBytes += replies.reduce(0) { $0 + $1.count }
        stateLock.unlock()
        // Public batch write: protocol numbers derived per packet from the IP
        // version nibble (AF_INET = 2, AF_INET6 = 30 on Darwin).
        packetFlow.writePackets(replies, withProtocols: replyProtocols)
    }

    /// IP version nibble -> Darwin protocol family number for writePackets.
    static func protocolFamily(for packet: Data) -> NSNumber? {
        guard let first = packet.first else { return nil }
        switch first >> 4 {
        case 4: return NSNumber(value: AF_INET)
        case 6: return NSNumber(value: AF_INET6)
        default: return nil
        }
    }

    /// ICMP echo request -> echo reply, recomputing the ICMP checksum.
    /// v4: type byte flips 8 -> 0, checksum covers bytes[20...].
    /// v6: type byte flips 128 -> 129 (ICMPv6 echo reply); the ICMPv6
    ///     pseudo-header checksum handling on the NEPacketTunnelFlow path is
    ///     a device-batch verification point (stack-dependent), named here
    ///     not hidden.
    /// Non-echo-request packets return nil (counted as dropped).
    static func icmpEchoReply(packet: Data) -> Data? {
        let headerLen: Int
        let typeOffset: Int
        switch packet.first.map({ $0 >> 4 }) {
        case 4:
            guard packet.count >= 21 else { return nil }
            let ihl = Int(packet[packet.startIndex] & 0x0F)
            headerLen = ihl * 4
            typeOffset = 20
        case 6:
            guard packet.count >= 41 else { return nil }
            headerLen = 40
            typeOffset = 40
        default:
            return nil
        }
        guard packet.count > typeOffset + 8 else { return nil } // ICMP header is 8 bytes
        guard headerLen <= typeOffset else { return nil }

        var reply = Data(packet)
        let typeIndex = reply.startIndex + typeOffset
        switch reply[typeIndex] {
        case 8: reply[typeIndex] = 0 // ICMP echo request -> reply
        case 128: reply[typeIndex] = 129 // ICMPv6 echo request -> reply
        default: return nil
        }
        // Recompute the checksum over the ICMP message (checksum field zeroed).
        let cksumIndex = reply.startIndex + typeOffset + 2
        reply[cksumIndex] = 0
        reply[reply.index(after: cksumIndex)] = 0
        let message = Data(reply.dropFirst(typeOffset))
        let sum = icmpChecksum(message)
        reply[cksumIndex] = UInt8((sum >> 8) & 0xFF)
        reply[reply.index(after: cksumIndex)] = UInt8(sum & 0xFF)
        return reply
    }

    /// Ones'-complement checksum over big-endian 16-bit words (wire order).
    static func icmpChecksum(_ bytes: Data) -> UInt16 {
        var sum: UInt32 = 0
        var i = bytes.startIndex
        while i + 1 < bytes.endIndex {
            sum += UInt32(bytes[i]) << 8 | UInt32(bytes[bytes.index(after: i)])
            i = bytes.index(i, offsetBy: 2)
        }
        if i < bytes.endIndex {
            sum += UInt32(bytes[i]) << 8
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }

    // MARK: - Samplers (1 Hz: throughput window + RSS)

    private func startSampler() {
        let timer = DispatchSource.makeTimerSource(queue: samplerQueue)
        timer.schedule(deadline: .now() + 1, repeating: 1)
        timer.setEventHandler { [weak self] in self?.sampleTick() }
        timer.resume()
        samplerTimer = timer
    }

    private func sampleTick() {
        stateLock.lock()
        let rx = rxWindowBytes
        let tx = txWindowBytes
        rxWindowBytes = 0
        txWindowBytes = 0
        stateLock.unlock()
        appendCsvRow(kind: "tick", rxWindow: rx, txWindow: tx, rssBytes: currentRssBytes())
    }

    /// RSS via mach task_info (MACH_TASK_BASIC_INFO = 20, mach/task_info.h —
    /// the flavor constant is not exported to Swift, hence the local copy).
    /// Swift FFI boilerplate: 待验 (compiles only under a real Apple toolchain).
    private func currentRssBytes() -> UInt64 {
        let MACH_TASK_BASIC_INFO: UInt32 = 20
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(
            MemoryLayout<mach_task_basic_info>.stride / MemoryLayout<natural_t>.stride)
        let kr = withUnsafeMutablePointer(to: &info) { infoPtr in
            infoPtr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), intPtr, &count)
            }
        }
        guard kr == KERN_SUCCESS else { return 0 }
        return info.resident_size
    }

    // MARK: - CSV sink (App Group container)

    /// CSV schema (rectangular: `kind` discriminates rows; event rows carry
    /// zeros in the numeric columns):
    /// `unix_ms,kind,rx_window_bytes,rx_bps,tx_window_bytes,tx_bps,rss_bytes`
    private func appendCsvRow(
        kind: String, rxWindow: Int = 0, txWindow: Int = 0, rssBytes: UInt64 = 0
    ) {
        guard let dir = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: appGroupID)
        else {
            NSLog("ril094: no app group container, csv row dropped")
            return
        }
        let url = dir.appendingPathComponent("ril094_metrics.csv")
        let bpsRx = kind == "tick" ? rxWindow : 0
        let bpsTx = kind == "tick" ? txWindow : 0
        let line = "\(currentUnixMs()),\(kind),\(rxWindow),\(bpsRx),\(txWindow),\(bpsTx),\(rssBytes)\n"
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(
                atPath: url.path,
                contents: Data("unix_ms,kind,rx_window_bytes,rx_bps,tx_window_bytes,tx_bps,rss_bytes\n".utf8))
        }
        guard let handle = try? FileHandle(forWritingTo: url) else { return }
        try? handle.seekToEnd()
        handle.write(Data(line.utf8))
        try? handle.close()
    }

    private func currentUnixMs() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000)
    }
}
