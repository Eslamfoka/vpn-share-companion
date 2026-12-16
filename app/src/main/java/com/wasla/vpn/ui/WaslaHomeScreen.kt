package com.wasla.vpn.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * الشاشة الرئيسية «وصلة VPN» — زرار شير واحد، حالة صادقة، بيانات اتصال نصية للابتوب،
 * رابط إعداد محلي بدل الـQR (آخر قرار من إسلام)، أجهزة متصلة وعداد بيانات.
 */
@Composable
fun WaslaHomeScreen(state: WaslaUiState, actions: WaslaUiActions) {
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text("وصلة VPN", fontSize = 30.sp, fontWeight = FontWeight.Bold)
            Text(
                "شارك اتصال الـVPN بتاعك مع موبايل تاني أو لابتوب",
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.75f),
            )

            // حالة الـVPN فوق — من غيره الشير مبيبدأش
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        if (state.vpnConnected) "الـVPN شغال ✅" else "الـVPN مش شغال ❌",
                        fontWeight = FontWeight.Bold, fontSize = 18.sp,
                    )
                    Text(
                        if (state.vpnConnected) "جاهز تشارك اتصاله"
                        else "شغّل تطبيق الـVPN بتاعك الأول، وبعدين دوس شير",
                    )
                    Text("الحالة: ${state.phase.label}")
                    state.errorMessage?.let {
                        Text(it, color = MaterialTheme.colorScheme.error)
                    }
                }
            }

            // وسيلة المشاركة
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ShareMethod.entries.forEach { method ->
                    FilterChip(
                        selected = state.method == method,
                        onClick = { if (!state.isSharing) actions.onMethodSelected(method) },
                        label = { Text(method.label) },
                    )
                }
            }

            // زرار شير الكبير
            Button(
                onClick = actions::onShareClicked,
                enabled = state.vpnConnected || state.isSharing,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.secondary,
                    contentColor = MaterialTheme.colorScheme.onSecondary,
                ),
                modifier = Modifier.fillMaxWidth().height(72.dp),
            ) {
                Text(
                    if (state.isSharing) "إيقاف المشاركة" else "شير — Share VPN",
                    fontSize = 22.sp, fontWeight = FontWeight.Bold,
                )
            }
            if (!state.vpnConnected && !state.isSharing) {
                Text("الزرار هيتفعّل أول ما الـVPN يشتغل — مفيش مشاركة من غير VPN أبدًا.")
            }

            if (state.isSharing) {
                // رابط الإعداد المحلي (Captive Portal) بدل الـQR
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("إعداد الجهاز التاني", fontWeight = FontWeight.Bold, fontSize = 18.sp)
                        Text(
                            if (state.setupPageReady)
                                "أول ما الجهاز التاني يوصل على الهوتسبوت، صفحة الإعداد هتفتح عنده لوحدها ويدوس «اتصل»."
                            else "صفحة الإعداد المحلية بتتجهّز…",
                        )
                        state.setupUrl?.let { Text("رابط الإعداد: $it") }
                    }
                }

                // بلوك نصي للابتوب + نسخ
                state.connectionText?.let { text ->
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("بيانات الاتصال (للاب توب يدوي)", fontWeight = FontWeight.Bold, fontSize = 18.sp)
                            Text(text)
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(onClick = actions::onCopyConnectionText) {
                                    Text("نسخ البيانات")
                                }
                                OutlinedButton(onClick = actions::onRegeneratePassword) {
                                    Text("كلمة سر جديدة")
                                }
                            }
                        }
                    }
                }

                // الأجهزة والعداد
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            "الأجهزة المتصلة: ${state.devices.size}",
                            fontWeight = FontWeight.Bold, fontSize = 18.sp,
                        )
                        if (state.devices.isEmpty()) Text("لسه مفيش جهاز وصل.")
                        state.devices.forEach { device ->
                            Row(
                                Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text("${device.name} — ↓ ${formatBytes(device.downloadedBytes)} ↑ ${formatBytes(device.uploadedBytes)}")
                                OutlinedButton(onClick = { actions.onDisconnectDevice(device.id) }) {
                                    Text("فصل")
                                }
                            }
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "استهلاك الجلسة: ↓ ${formatBytes(state.sessionDownloadedBytes)}" +
                                " ↑ ${formatBytes(state.sessionUploadedBytes)}" +
                                (state.dataLimitBytes?.let { " من حد ${formatBytes(it)}" } ?: ""),
                        )
                    }
                }
            }

            Text(
                "لو الـVPN وقع أثناء المشاركة، المشاركة بتقف فورًا ومفيش نت بيعدي مكشوف (Kill Switch).",
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.75f),
            )
        }
    }
}

fun formatBytes(bytes: Long): String = when {
    bytes < 1_024 -> "$bytes بايت"
    bytes < 1_024 * 1_024 -> "%.1f كيلوبايت".format(bytes / 1024.0)
    bytes < 1_024L * 1_024 * 1_024 -> "%.1f ميجابايت".format(bytes / (1024.0 * 1024))
    else -> "%.2f جيجابايت".format(bytes / (1024.0 * 1024 * 1024))
}
