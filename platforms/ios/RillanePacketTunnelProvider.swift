import Foundation
import NetworkExtension

/// Minimal path wiring NEPacketTunnelProvider to rillane-ffi (P3-4).
///
/// The data plane mirrors the Android VpnService shape: the system TUN fd is handed
/// to Rust (rillane_ffi_tun_start owns it and runs the ICMP echo rotation); the real
/// TCP/UDP proxy path lands with the P1-2 TunIngress integration — at that point the
/// fd holder switches to TunIngress and this class keeps its shape.
///
/// Build prerequisites (README "integration steps" section):
/// 1. `librillane_ffi.a/so` (aarch64-apple-ios) is produced by `build.sh` (macOS side);
/// 2. the bridging header imports `rillane_ffi.h` (crates/rillane-ffi/include/);
/// 3. a Packet Tunnel Provider extension target is declared in the host App.
class RillanePacketTunnelProvider: NEPacketTunnelProvider {

    /// FFI handle (reused across the session lifetime; 0 = not started)
    private var ffiHandle: UnsafeMutableRawPointer? = nil

    /// RIL-094 experimental engine (public packetFlow batch probe); nil on
    /// the fd baseline path. The baseline fd handoff below stays untouched.
    private var ril094Engine: Ril094ProbeEngine? = nil

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        // 1) start the full rillane runtime (config delivered via provider preferences,
        //    shared through the App Group)
        let configYaml = Self.loadConfigYaml() ?? Self.defaultConfigYaml
        guard let yaml = configYaml.cString(using: .utf8) else {
            completionHandler(NETunnelProviderError(code: .configurationInvalid)); return
        }
        guard let handle = rillane_ffi_start(yaml, yaml.count - 1) else {
            let msg = rillane_ffi_last_error().map { String(cString: $0) } ?? "unknown"
            rillane_ffi_free_string(rillane_ffi_last_error())
            NSLog("rillane runtime start failed: \(msg)")
            completionHandler(NETunnelProviderError(code: .configurationWriteFailed)); return
        }
        ffiHandle = handle

        // 2) tunnel network settings: IPv4 10.111.0.2/24 + test-subnet routes (same
        //    scope as the Android demo — global routing opens only after the P1-2
        //    TunIngress real proxy path lands)
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.111.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.111.0.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route(destinationAddress: "10.111.0.0", destinationSubnetMask: "255.255.255.0")]
        settings.ipv4Settings = ipv4
        settings.mtu = 1500 as NSNumber

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self, error == nil else {
                completionHandler(error); return
            }
            // RIL-094 experimental path: App Group pref `ril094_mode` = "public-batch"
            // runs the public packetFlow batch probe (readPackets/writePackets echo
            // plane + throughput/RSS CSV) instead of the fd handoff. Default stays
            // the RIL-043 fd baseline below — untouched.
            if Self.ril094Mode() == "public-batch" {
                let engine = Ril094ProbeEngine(packetFlow: self.packetFlow)
                self.ril094Engine = engine
                engine.start()
                NSLog("ril094: public-batch probe active (fd baseline skipped)")
                completionHandler(nil); return
            }
            // 3) fd handoff: packetFlow's socket fd goes to Rust (reading the private
            //    fd via KVC is established practice in the NEPacketTunnelProvider
            //    ecosystem; system revocation ends through stopTunnel)
            let fd = self.packetFlow.value(forKey: "socket.fileDescriptor") as? Int32 ?? -1
            guard fd >= 0, rillane_ffi_tun_start(handle, fd) == 0 else {
                let msg = rillane_ffi_last_error().map { String(cString: $0) } ?? "unknown"
                NSLog("rillane tun start failed: \(msg)")
                completionHandler(NETunnelProviderError(code: .configurationWriteFailed)); return
            }
            NSLog("rillane tunnel up; ping 10.111.0.1 verifies one traffic round")
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        ril094Engine?.cancel()
        ril094Engine = nil
        if let handle = ffiHandle {
            rillane_ffi_stop(handle) // stops the TUN thread first internally (fd closes with it)
            ffiHandle = nil
        }
        completionHandler()
    }

    // MARK: - Configuration

    /// RIL-094 probe mode selector (App Group pref `ril094_mode`); absent or
    /// unknown values fall back to the fd baseline — the probe never wins by
    /// accident.
    private static func ril094Mode() -> String {
        guard let dict = UserDefaults(suiteName: "group.dev.rillane.shared"),
              let raw = dict["ril094_mode"] as? String else { return "fd" }
        return raw
    }

    /// Provider preferences (the YAML the host App delivers via saveProviderConfiguration)
    private static func loadConfigYaml() -> String? {
        guard let dict = UserDefaults(suiteName: "group.dev.rillane.shared")?,
              let yaml = dict["rillaneConfigYaml"] as? String else { return nil }
        return yaml
    }

    /// Fallback minimal config (same shape as Android assets/rillane.yaml)
    private static let defaultConfigYaml = """
    control:
      api_bind: 127.0.0.1:9090
      uds_path: null
      admin_token: demo-token
    telemetry:
      log_level: info
      enable_metrics: false
      enable_tracing: false
    ingress:
      - name: socks-in
        type: socks5
        bind: 127.0.0.1:7890
    egress:
      - name: direct-main
        type: direct
    routing:
      default_node: direct-main
      groups: []
      rules: []
    """
}

/// Minimal error shape (localized descriptions to be added with the production face)
final class NETunnelProviderError: Error {
    enum Code {
        case configurationInvalid
        case configurationWriteFailed
    }
    let code: Code
    init(code: Code) { self.code = code }
}
