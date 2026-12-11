// Minimal iOS NetworkExtension (NEPacketTunnelProvider) integration for Aether SDK v2.
// Link libaether.a (built with --profile release-small for aarch64-apple-ios) and include aether.h
// in your bridging header. Enforces UltraLow memory profile (<15 MB Jetsam NetworkExtension cap).

import Foundation
import NetworkExtension

final class AetherPacketTunnelProvider: NEPacketTunnelProvider {
    private var instanceId: UInt64 = 0

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "162.159.198.2")
        settings.mtu = 1280
        let ipv4 = NEIPv4Settings(addresses: ["172.16.0.2"], subnetMasks: ["255.255.255.252"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        let dns = NEDNSSettings(servers: ["172.16.0.1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error {
                completionHandler(error)
                return
            }
            guard let self = self else {
                completionHandler(nil)
                return
            }
            let tunFd = self.extractTunFd()
            let dataDir = FileManager.default
                .urls(for: .applicationSupportDirectory, in: .userDomainMask)
                .first?.path ?? NSTemporaryDirectory()

            // Pass UltraLow tuning + injected TUN fd via canonical v2 JSON schema.
            let cfg: [String: Any] = [
                "schema_version": 2,
                "storage": ["data_dir": dataDir],
                "inbound": [
                    "socks": "127.0.0.1:1819",
                    "tun": ["enabled": tunFd >= 0, "fd": tunFd, "mtu": 1280, "ipv4": "172.16.0.2/30"],
                    "dns_server": ["fake_ip": true, "block_dot_on_fakeip": true],
                ],
                "transport": ["protocol": "masque", "auto": true],
                "runtime": ["perf_profile": "low"],
            ]
            guard let data = try? JSONSerialization.data(withJSONObject: cfg),
                  let json = String(data: data, encoding: .utf8),
                  let createdPtr = aether_instance_new(json)
            else {
                completionHandler(NSError(domain: "Aether", code: 1))
                return
            }
            let created = String(cString: createdPtr)
            aether_string_free(createdPtr)
            if let parsed = try? JSONSerialization.jsonObject(with: Data(created.utf8)) as? [String: Any],
               let id = parsed["instance"] as? UInt64 {
                self.instanceId = id
                if let res = aether_instance_start(id) {
                    aether_string_free(res)
                }
            }
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        if instanceId != 0 {
            if let r = aether_instance_stop(instanceId) { aether_string_free(r) }
            if let r = aether_instance_free(instanceId) { aether_string_free(r) }
            instanceId = 0
        }
        completionHandler()
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        if instanceId != 0, let r = aether_instance_notify_power_state(instanceId, 1) {
            aether_string_free(r)
        }
        completionHandler()
    }

    override func wake() {
        if instanceId != 0 {
            if let r = aether_instance_notify_power_state(instanceId, 0) { aether_string_free(r) }
            if let r = aether_instance_notify_network_changed(instanceId, nil) { aether_string_free(r) }
        }
    }

    private func extractTunFd() -> Int32 {
        return packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32 ?? -1
    }
}
