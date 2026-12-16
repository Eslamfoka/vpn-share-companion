package com.wasla.vpn

import com.wasla.vpn.ui.ShareMethod
import com.wasla.vpn.ui.WaslaUiState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * حالة الواجهة المشتركة: خدمة المشاركة هي اللي بتكتب الحالة،
 * والـActivity بتعرضها وتبعت أوامر المستخدم للخدمة.
 */
object ShareController {
    private val _state = MutableStateFlow(WaslaUiState())
    val state: StateFlow<WaslaUiState> = _state.asStateFlow()

    /** وسيلة المشاركة اللي اختارها المستخدم قبل ما يدوس شير. */
    @Volatile
    var selectedMethod: ShareMethod = ShareMethod.HOTSPOT

    fun update(transform: (WaslaUiState) -> WaslaUiState) {
        _state.update(transform)
    }
}
