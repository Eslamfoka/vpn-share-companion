package com.wasla.vpn

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.lifecycle.lifecycleScope
import com.wasla.proxy.AndroidVpnChecker
import com.wasla.vpn.service.WaslaShareService
import com.wasla.vpn.ui.ShareMethod
import com.wasla.vpn.ui.WaslaHomeScreen
import com.wasla.vpn.ui.WaslaTheme
import com.wasla.vpn.ui.WaslaUiActions
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * شاشة «وصلة VPN» الوحيدة: بتعرض حالة [ShareController] وبتبعت أوامر
 * المستخدم لخدمة المشاركة. منطق التشغيل كله في الخدمة مش هنا.
 */
class MainActivity : ComponentActivity(), WaslaUiActions {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // تحديث حالة الـVPN في الواجهة حتى والمشاركة واقفة (الزرار مبيتفعّلش من غير VPN).
        lifecycleScope.launch {
            val checker = AndroidVpnChecker(this@MainActivity)
            while (true) {
                if (!ShareController.state.value.isSharing) {
                    ShareController.update {
                        it.copy(
                            vpnConnected = checker.isVpnActive(),
                            method = ShareController.selectedMethod,
                        )
                    }
                }
                delay(2_000)
            }
        }

        setContent {
            val state by ShareController.state.collectAsState()
            WaslaTheme {
                WaslaHomeScreen(state = state, actions = this@MainActivity)
            }
        }
    }

    override fun onShareClicked() {
        val sharing = ShareController.state.value.isSharing
        val intent = Intent(this, WaslaShareService::class.java)
        if (sharing) {
            intent.action = WaslaShareService.ACTION_STOP
            startService(intent)
        } else {
            intent.action = WaslaShareService.ACTION_START
            startForegroundService(intent)
        }
    }

    override fun onMethodSelected(method: ShareMethod) {
        ShareController.selectedMethod = method
        ShareController.update { it.copy(method = method) }
    }

    override fun onCopyConnectionText() {
        val text = ShareController.state.value.connectionText ?: return
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("وصلة VPN — بيانات الاتصال", text))
    }

    override fun onRegeneratePassword() {
        startService(
            Intent(this, WaslaShareService::class.java)
                .setAction(WaslaShareService.ACTION_REGEN_PASSWORD),
        )
    }

    override fun onDisconnectDevice(deviceId: String) {
        startService(
            Intent(this, WaslaShareService::class.java)
                .setAction(WaslaShareService.ACTION_DISCONNECT_DEVICE)
                .putExtra(WaslaShareService.EXTRA_DEVICE_ID, deviceId),
        )
    }
}
