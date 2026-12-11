package dev.aether

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import org.json.JSONObject

/**
 * Reference unrooted Android VpnService integrating libaether.so (SDK v2):
 * - Passes VpnService.Builder.establish().detachFd() -> inbound.tun.fd
 * - Roots all writable files under filesDir/aether -> storage.data_dir
 * - Resolves psiphon/lyrebird from applicationInfo.nativeLibraryDir -> storage.native_lib_dir
 * - Excludes self package to keep Go child transports loop-free + wires protect(fd) for Rust sockets
 * - Pushes ConnectivityManager DNS/network changes and PowerManager Doze transitions directly into Aether
 */
class AetherVpnService : VpnService() {
    companion object {
        init {
            System.loadLibrary("aether_jni")
        }
        @JvmStatic external fun nativeValidateConfig(configJson: String): String
    }

    private external fun nativeCreateBridge(): Long
    private external fun nativeCreateInstance(configJson: String, bridgePtr: Long): String
    private external fun nativeAttachCallbacks(id: Long, bridgePtr: Long)
    private external fun nativeStart(id: Long): String
    private external fun nativeStopAndFree(id: Long, bridgePtr: Long): String
    private external fun nativeStats(id: Long): String
    private external fun nativeNotifyNetworkChanged(id: Long, dnsCsv: String?)
    private external fun nativeNotifyPowerState(id: Long, idle: Boolean)

    private var instanceId: Long = 0L
    private var bridgePtr: Long = 0L
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    private var dozeReceiver: BroadcastReceiver? = null

    fun startTunnel(mtu: Int = 1280) {
        val builder = Builder()
            .setSession("Aether")
            .setMtu(mtu)
            .addAddress("172.16.0.2", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("172.16.0.1")
            .addDisallowedApplication(packageName)

        val tunFd = builder.establish()?.detachFd()
            ?: error("VpnService.Builder.establish() returned null")

        val dataDir = filesDir.resolve("aether").apply { mkdirs() }.absolutePath
        val nativeLibDir = applicationInfo.nativeLibraryDir

        val config = JSONObject().apply {
            put("schema_version", 2)
            put("storage", JSONObject().apply {
                put("data_dir", dataDir)
                put("native_lib_dir", nativeLibDir)
            })
            put("inbound", JSONObject().apply {
                put("socks", "127.0.0.1:1819")
                put("tun", JSONObject().apply {
                    put("fd", tunFd)
                    put("mtu", mtu)
                    put("ipv4", "172.16.0.2/30")
                })
                put("dns_server", JSONObject().apply {
                    put("listen", "127.0.0.1:1053")
                    put("fake_ip", true)
                    put("block_dot_on_fakeip", true)
                })
            })
            put("transport", JSONObject().apply {
                put("protocol", "masque")
                put("auto", true)
            })
            put("obfuscation", JSONObject().apply {
                put("noize", JSONObject().put("preset", "stealth"))
            })
            put("runtime", JSONObject().apply {
                put("offline_guard", true)
                put("log_level", "info")
            })
        }.toString()

        bridgePtr = nativeCreateBridge()
        val created = JSONObject(nativeCreateInstance(config, bridgePtr))
        require(created.optBoolean("ok")) { "aether_instance_new failed: $created" }
        instanceId = created.getLong("instance")
        nativeAttachCallbacks(instanceId, bridgePtr)
        registerSystemObservers()
        nativeStart(instanceId)
    }

    private fun registerSystemObservers() {
        val cm = getSystemService(ConnectivityManager::class.java)
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                if (instanceId == 0L) return
                val dnsCsv = lp.dnsServers.mapNotNull { it.hostAddress }.joinToString(",")
                nativeNotifyNetworkChanged(instanceId, dnsCsv.ifEmpty { null })
            }
            override fun onAvailable(network: Network) {
                if (instanceId != 0L) nativeNotifyNetworkChanged(instanceId, null)
            }
        }
        cm.registerDefaultNetworkCallback(cb)
        netCallback = cb

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            val pm = getSystemService(PowerManager::class.java)
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(context: Context?, intent: Intent?) {
                    if (instanceId != 0L) nativeNotifyPowerState(instanceId, pm.isDeviceIdleMode)
                }
            }
            registerReceiver(receiver, IntentFilter(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED))
            dozeReceiver = receiver
        }
    }

    /** Invoked from JNI worker thread on state_changed, endpoint, exit_colo, scan_progress, error. */
    @Suppress("unused")
    fun onCoreEvent(eventJson: String) {
        // Dispatch to LiveData / StateFlow in your app UI.
    }

    fun currentStatsJson(): String = if (instanceId != 0L) nativeStats(instanceId) else "{}"

    override fun onDestroy() {
        netCallback?.let { runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) } }
        dozeReceiver?.let { runCatching { unregisterReceiver(it) } }
        if (instanceId != 0L) {
            nativeStopAndFree(instanceId, bridgePtr)
            instanceId = 0L
            bridgePtr = 0L
        }
        super.onDestroy()
    }
}
