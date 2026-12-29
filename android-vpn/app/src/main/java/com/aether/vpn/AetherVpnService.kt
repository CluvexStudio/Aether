package com.aether.vpn

import android.net.VpnService

/**
 * Android VPN entry point.
 *
 * The production implementation must attach the TUN file descriptor to a
 * TUN-to-SOCKS5 packet engine and route its upstream through Aether's local
 * SOCKS5 listener. Do not establish a black-hole VPN before that engine is ready.
 */
class AetherVpnService : VpnService()
