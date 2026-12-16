package com.wasla.vpn.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

// ألوان «وصلة VPN» المعتمدة: كحلي غامق + تركوازي + برتقالي للزرار الرئيسي
private val WaslaColors = darkColorScheme(
    primary = Color(0xFF14B8A6),       // تركوازي
    onPrimary = Color(0xFF04211D),
    secondary = Color(0xFFF97316),     // برتقالي زرار شير
    onSecondary = Color(0xFF2A1200),
    background = Color(0xFF0B1220),    // كحلي غامق
    surface = Color(0xFF131C2E),
    onBackground = Color(0xFFE6EDF7),
    onSurface = Color(0xFFE6EDF7),
    error = Color(0xFFF87171),
)

@Composable
fun WaslaTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = WaslaColors, content = content)
}
