package com.aether.vpn

import android.Manifest
import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat

class MainActivity : ComponentActivity() {
    private var statusState by mutableStateOf("آماده‌به‌کار")
    private var messageState by mutableStateOf("برای محافظت از تمام ترافیک گوشی، اتصال را بزنید")
    private var connectedState by mutableStateOf(false)

    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        requestVpnPermission()
    }
    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) startVpnService()
        else updateState("مجوز لازم است", "مجوز VPN از طرف سیستم تأیید نشد", false)
    }

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != AetherVpnService.ACTION_STATE) return
            val state = intent.getStringExtra(AetherVpnService.EXTRA_STATE) ?: "نامشخص"
            val message = intent.getStringExtra(AetherVpnService.EXTRA_MESSAGE) ?: ""
            updateState(state, message, state == "متصل")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prefs = getSharedPreferences("vpn_state", MODE_PRIVATE)
        statusState = prefs.getString("state", "آماده‌به‌کار") ?: "آماده‌به‌کار"
        messageState = prefs.getString("message", "برای محافظت از تمام ترافیک گوشی، اتصال را بزنید") ?: ""
        connectedState = statusState == "متصل"
        setContent {
            AetherScreen(
                status = statusState,
                message = messageState,
                connected = connectedState,
                onConnect = ::beginConnect,
                onDisconnect = ::disconnect
            )
        }
    }

    override fun onStart() {
        super.onStart()
        val filter = IntentFilter(AetherVpnService.ACTION_STATE)
        ContextCompat.registerReceiver(this, stateReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        val prefs = getSharedPreferences("vpn_state", MODE_PRIVATE)
        updateState(
            prefs.getString("state", statusState) ?: statusState,
            prefs.getString("message", messageState) ?: messageState,
            prefs.getString("state", statusState) == "متصل"
        )
    }

    override fun onStop() {
        try { unregisterReceiver(stateReceiver) } catch (_: Exception) {}
        super.onStop()
    }

    private fun beginConnect() {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else requestVpnPermission()
    }

    private fun requestVpnPermission() {
        val intent = VpnService.prepare(this)
        if (intent == null) startVpnService() else vpnPermission.launch(intent)
    }

    private fun startVpnService() {
        updateState("در حال آماده‌سازی", "در حال شروع سرویس VPN", false)
        val intent = Intent(this, AetherVpnService::class.java).setAction(AetherVpnService.ACTION_START)
        ContextCompat.startForegroundService(this, intent)
    }

    private fun disconnect() {
        val intent = Intent(this, AetherVpnService::class.java).setAction(AetherVpnService.ACTION_STOP)
        startService(intent)
    }

    private fun updateState(state: String, message: String, connected: Boolean) {
        statusState = state
        messageState = message
        connectedState = connected
    }
}

@Composable
private fun AetherScreen(status: String, message: String, connected: Boolean, onConnect: () -> Unit, onDisconnect: () -> Unit) {
    val navy = Color(0xFF071426)
    val cyan = Color(0xFF55D6D0)
    val muted = Color(0xFF9FB2C6)
    MaterialTheme(colorScheme = darkColorScheme(primary = cyan, background = navy, surface = Color(0xFF142D47))) {
        Surface(modifier = Modifier.fillMaxSize(), color = navy) {
            Column(
                modifier = Modifier.fillMaxSize().background(Brush.verticalGradient(listOf(Color(0xFF12314D), navy))).padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Spacer(Modifier.height(32.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.Shield, contentDescription = null, tint = cyan, modifier = Modifier.size(30.dp))
                    Spacer(Modifier.width(10.dp))
                    Text("AETHER", color = Color.White, fontSize = 29.sp, fontWeight = FontWeight.Black, letterSpacing = 4.sp)
                }
                Text("SECURE • PRIVATE • CONNECTED", color = muted, fontSize = 10.sp, letterSpacing = 2.sp)
                Spacer(Modifier.height(48.dp))
                Surface(shape = CircleShape, color = if (connected) Color(0xFF174E50) else Color(0xFF1C4960), modifier = Modifier.size(132.dp)) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(Icons.Filled.Security, contentDescription = null, tint = cyan, modifier = Modifier.size(66.dp))
                    }
                }
                Spacer(Modifier.height(22.dp))
                Text(status, color = Color.White, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(8.dp))
                Text(message, color = muted, fontSize = 13.sp, lineHeight = 20.sp)
                Spacer(Modifier.height(32.dp))
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(22.dp),
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF142D47))
                ) {
                    Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                        InfoRow("پروتکل", "Aether • MASQUE")
                        HorizontalDivider(color = Color(0xFF29435B))
                        InfoRow("مسیریابی", "تمام ترافیک دستگاه")
                        HorizontalDivider(color = Color(0xFF29435B))
                        InfoRow("رمزنگاری", "تونل WARP")
                    }
                }
                Spacer(Modifier.height(28.dp))
                Button(
                    onClick = if (connected) onDisconnect else onConnect,
                    modifier = Modifier.fillMaxWidth().height(58.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = if (connected) Color(0xFFB94C5B) else cyan),
                    shape = RoundedCornerShape(17.dp)
                ) {
                    Icon(if (connected) Icons.Filled.Lock else Icons.Filled.Security, contentDescription = null, tint = navy)
                    Spacer(Modifier.width(10.dp))
                    Text(if (connected) "قطع اتصال" else "اتصال امن", color = navy, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                }
                Spacer(Modifier.weight(1f))
                Text("Aether Core • Android VPN Service", color = Color(0xFF7289A0), fontSize = 11.sp)
                Text("نسخه 0.2.0", color = Color(0xFF526B83), fontSize = 10.sp)
            }
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        Text(label, color = Color(0xFF9FB2C6), fontSize = 13.sp)
        Text(value, color = Color.White, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
    }
}
