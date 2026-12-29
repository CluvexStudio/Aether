package com.aether.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.content.pm.ServiceInfo
import android.util.Log
import hev.htproxy.TProxyService
import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class AetherVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.aether.vpn.START"
        const val ACTION_STOP = "com.aether.vpn.STOP"
        const val ACTION_STATE = "com.aether.vpn.STATE"
        const val EXTRA_STATE = "state"
        const val EXTRA_MESSAGE = "message"
        private const val CHANNEL_ID = "aether_vpn"
        private const val NOTIFICATION_ID = 1819
        private const val TAG = "AetherVpn"
    }

    private val worker = Executors.newSingleThreadExecutor()
    private val stopping = AtomicBoolean(false)
    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var coreJob = 0L
    @Volatile private var tunnelStarted = false
    @Volatile private var pipelineActive = false

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopping.set(true)
                stopPipeline()
                publish("قطع‌شده", "اتصال VPN قطع شد")
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
            }
            ACTION_START -> {
                if (!pipelineActive) {
                    stopping.set(false)
                    pipelineActive = true
                    startForegroundCompat()
                    publish("در حال آماده‌سازی", "در حال راه‌اندازی هسته Aether")
                    worker.execute { runPipeline() }
                }
            }
        }
        return START_NOT_STICKY
    }

    private fun runPipeline() {
        try {
            check(!stopping.get()) { "اتصال لغو شد" }
            val configDir = File(filesDir, "aether").apply { mkdirs() }
            val args = "[\"--masque\",\"--balanced\",\"-4\",\"--quick-reconnect\"]"
            val start = JSONObject(AetherNative.startCore(args, configDir.absolutePath))
            check(start.optBoolean("ok")) { start.optString("error", "راه‌اندازی هسته Aether ناموفق بود") }
            coreJob = start.optLong("job")
            check(coreJob > 0) { "شناسه اجرای هسته دریافت نشد" }

            publish("در حال اتصال به Aether", "در حال یافتن مسیر امن و بررسی تونل")
            val deadline = System.currentTimeMillis() + 180_000L
            var ready = false
            while (!stopping.get() && System.currentTimeMillis() < deadline) {
                val job = JSONObject(AetherNative.pollJob(coreJob))
                check(job.optBoolean("ok")) { job.optString("error", "خطا در بررسی وضعیت هسته") }
                if (job.optString("state") == "done") {
                    val result = job.optJSONObject("result") ?: JSONObject()
                    throw IllegalStateException(result.optString("error", "هسته Aether پیش از آماده‌شدن متوقف شد"))
                }
                if (socksConnectTest()) {
                    ready = true
                    break
                }
                Thread.sleep(800)
            }
            check(!stopping.get()) { "اتصال لغو شد" }
            check(ready) { "هسته Aether در زمان مجاز تونل قابل استفاده‌ای ایجاد نکرد" }

            publish("در حال فعال‌سازی VPN", "تونل امن آماده است؛ در حال انتقال ترافیک گوشی")
            val builder = Builder()
                .setSession("Aether VPN")
                .setMtu(1280)
                .addAddress("198.18.0.1", 15)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("1.1.1.1")
                .addAddress("fdfe:dcba:9876::1", 126)
                .addRoute("::", 0)
                .addDnsServer("2606:4700:4700::1111")
            builder.addDisallowedApplication(packageName)
            val descriptor = builder.establish() ?: throw IllegalStateException("اندروید رابط VPN را ایجاد نکرد")
            tun = descriptor

            val config = File(cacheDir, "hev-tun.yml")
            config.writeText(
                """
                tunnel:
                  name: tun0
                  mtu: 1280
                  ipv4: 198.18.0.1
                  ipv6: 'fdfe:dcba:9876::1'
                  icmp: 'reply'
                socks5:
                  address: 127.0.0.1
                  port: 1819
                  domain-address-type: unspec
                  udp: 'udp'
                misc:
                  log-level: warn
                """.trimIndent()
            )
            if (!TProxyService.TProxyStartService(config.absolutePath, descriptor.fd)) {
                throw IllegalStateException("موتور TUN-to-SOCKS نتوانست راه‌اندازی شود")
            }
            tunnelStarted = true
            promoteActiveVpnForeground()
            publish("متصل", "تمام ترافیک IPv4 و IPv6 از تونل Aether عبور می‌کند")

            while (!stopping.get()) {
                if (!TProxyService.TProxyIsRunning()) {
                    throw IllegalStateException("پل انتقال ترافیک TUN متوقف شد")
                }
                val job = JSONObject(AetherNative.pollJob(coreJob))
                if (job.optString("state") == "done") {
                    val result = job.optJSONObject("result") ?: JSONObject()
                    throw IllegalStateException(result.optString("error", "هسته Aether متوقف شد"))
                }
                Thread.sleep(1200)
            }
        } catch (e: Exception) {
            Log.e(TAG, "VPN pipeline failed", e)
            if (!stopping.get()) publish("خطا", e.message ?: "خطای ناشناخته در اتصال")
        } finally {
            stopPipeline()
            pipelineActive = false
            if (!stopping.get()) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    private fun socksConnectTest(): Boolean {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress("127.0.0.1", 1819), 1500)
                socket.soTimeout = 3500
                val out: OutputStream = socket.getOutputStream()
                val input: InputStream = socket.getInputStream()
                out.write(byteArrayOf(5, 1, 0))
                val greeting = ByteArray(2)
                readFully(input, greeting)
                if (greeting[0].toInt() != 5 || greeting[1].toInt() != 0) return false
                out.write(byteArrayOf(5, 1, 0, 1, 1, 1, 1, 1, 1, -69))
                val head = ByteArray(4)
                readFully(input, head)
                if (head[0].toInt() != 5 || head[1].toInt() != 0) return false
                val addressLength = when (head[3].toInt() and 0xff) {
                    1 -> 4
                    4 -> 16
                    3 -> {
                        val len = input.read()
                        if (len < 0) return false
                        len
                    }
                    else -> return false
                }
                val tail = ByteArray(addressLength + 2)
                readFully(input, tail)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun readFully(input: InputStream, buffer: ByteArray) {
        var offset = 0
        while (offset < buffer.size) {
            val count = input.read(buffer, offset, buffer.size - offset)
            if (count < 0) throw IllegalStateException("پاسخ SOCKS ناقص بود")
            offset += count
        }
    }

    @Synchronized
    private fun stopPipeline() {
        if (tunnelStarted) {
            try { TProxyService.TProxyStopService() } catch (e: Exception) { Log.w(TAG, "TUN stop failed", e) }
            tunnelStarted = false
        }
        try { tun?.close() } catch (_: Exception) {}
        tun = null
        if (coreJob > 0) {
            try { AetherNative.cancelJob(coreJob) } catch (_: Exception) {}
            try { AetherNative.freeJob(coreJob) } catch (_: Exception) {}
            coreJob = 0L
        }
    }

    private fun startForegroundCompat() {
        val notification = buildNotification("در حال اتصال")
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun promoteActiveVpnForeground() {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, buildNotification("VPN فعال است"), ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        }
    }

    private fun buildNotification(text: String): Notification {
        val launch = packageManager.getLaunchIntentForPackage(packageName)
        val pending = launch?.let {
            android.app.PendingIntent.getActivity(
                this, 0, it,
                android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
            )
        }
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL_ID) else Notification.Builder(this)
        return builder.setContentTitle("Aether VPN").setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock).setOngoing(true)
            .setCategory(Notification.CATEGORY_SERVICE).setContentIntent(pending).build()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            val channel = NotificationChannel(CHANNEL_ID, "Aether VPN", NotificationManager.IMPORTANCE_LOW)
            channel.description = "وضعیت اتصال امن Aether"
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun publish(state: String, message: String) {
        val prefs = getSharedPreferences("vpn_state", MODE_PRIVATE)
        prefs.edit().putString("state", state).putString("message", message).apply()
        val intent = Intent(ACTION_STATE).setPackage(packageName)
            .putExtra(EXTRA_STATE, state).putExtra(EXTRA_MESSAGE, message)
        sendBroadcast(intent)
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, buildNotification(message))
    }

    override fun onDestroy() {
        stopping.set(true)
        stopPipeline()
        worker.shutdownNow()
        super.onDestroy()
    }
}
