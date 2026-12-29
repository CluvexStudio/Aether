package com.aether.vpn

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

class MainActivity : ComponentActivity() {
    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val message = if (result.resultCode == Activity.RESULT_OK) {
            "مجوز VPN صادر شد؛ موتور تونل هنوز متصل نشده است."
        } else {
            "برای استفاده از VPN باید مجوز سیستم را تأیید کنید."
        }
        setStatus(message)
    }

    private var statusSink: ((String) -> Unit)? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            var status by remember { mutableStateOf("آماده‌به‌کار") }
            statusSink = { status = it }
            AetherScreen(
                status = status,
                onConnect = {
                    val intent = VpnService.prepare(this)
                    if (intent == null) status = "مجوز VPN قبلاً صادر شده؛ اتصال تا آماده‌شدن موتور غیرفعال است."
                    else vpnPermission.launch(intent)
                },
                onDisconnect = { status = "اتصالی برقرار نشده است." }
            )
        }
    }

    private fun setStatus(value: String) { statusSink?.invoke(value) }
}

@Composable
private fun AetherScreen(status: String, onConnect: () -> Unit, onDisconnect: () -> Unit) {
    val navy = Color(0xFF071426)
    val cyan = Color(0xFF55D6D0)
    MaterialTheme {
        Surface(modifier = Modifier.fillMaxSize(), color = navy) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Brush.verticalGradient(listOf(Color(0xFF102B46), navy)))
                    .padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Spacer(Modifier.height(34.dp))
                Text("AETHER", color = Color.White, fontSize = 30.sp, fontWeight = FontWeight.Black, letterSpacing = 5.sp)
                Text("SECURE TUNNEL", color = cyan, fontSize = 11.sp, letterSpacing = 3.sp)
                Spacer(Modifier.height(52.dp))
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(28.dp),
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF142D47))
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Surface(shape = CircleShape, color = Color(0xFF1C4960), modifier = Modifier.padding(12.dp)) {
                            androidx.compose.material3.Icon(
                                Icons.Filled.Security, contentDescription = null,
                                tint = cyan, modifier = Modifier.padding(22.dp)
                            )
                        }
                        Spacer(Modifier.height(14.dp))
                        Text("وضعیت اتصال", color = Color.LightGray, fontSize = 14.sp)
                        Text(status, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                        Spacer(Modifier.height(24.dp))
                        Button(
                            onClick = onConnect,
                            modifier = Modifier.fillMaxWidth().height(54.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = cyan),
                            shape = RoundedCornerShape(16.dp)
                        ) {
                            androidx.compose.material3.Icon(Icons.Filled.Lock, contentDescription = null, tint = navy)
                            Text("  اتصال", color = navy, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                        }
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = onDisconnect,
                            modifier = Modifier.fillMaxWidth().height(48.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF29435B)),
                            shape = RoundedCornerShape(16.dp)
                        ) { Text("قطع اتصال", color = Color.White) }
                    }
                }
                Spacer(Modifier.height(22.dp))
                Row(horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
                    Text("●", color = cyan)
                    Text("  Android VPN • Aether Core", color = Color(0xFFB7C7D7), fontSize = 12.sp)
                }
                Spacer(Modifier.weight(1f))
                Text(
                    "نسخه توسعه — اتصال واقعی پس از یکپارچه‌سازی پل TUN به SOCKS5 فعال می‌شود.",
                    color = Color(0xFF91A6BA), fontSize = 11.sp
                )
            }
        }
    }
}
