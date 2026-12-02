package dev.saned.assistant

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.os.Bundle
import android.util.Log
import io.github.libxposed.api.XposedModule
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

object DiagnosticLogger {

    @Volatile var xposedModule: XposedModule? = null
    @Volatile var cachedContext: Context? = null

    @Volatile var hookEarlyCloaker: Boolean = true
    @Volatile var hookSecCloaker: Boolean = true
    @Volatile var hookLocation: Boolean = true
    @Volatile var hookDeviceSpoofer: Boolean = true
    @Volatile var hookOrders: Boolean = true
    @Volatile var hookBootstrapLoop: Boolean = true
    @Volatile var isLogCaptureEnabled: Boolean = true

    private const val MAX_RAM_LINES = 4000
    private val recentRamLines = ArrayDeque<String>(MAX_RAM_LINES + 32)
    private val crashHandlerInstalled = AtomicBoolean(false)
    private val providerUri: Uri = Uri.parse("content://dev.jing.fixninja.XposedService")
    private val logExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "NDriver-DiagLogger").apply {
            isDaemon = true
            priority = Thread.MIN_PRIORITY + 2
        }
    }

    @JvmStatic
    fun getRecentLogsBatchText(maxLines: Int = 320): String {
        synchronized(recentRamLines) {
            if (recentRamLines.isEmpty()) return ""
            val list = recentRamLines.toList()
            val slice = if (list.size > maxLines) list.takeLast(maxLines) else list
            return slice.joinToString("\n")
        }
    }

    @JvmStatic
    fun clearRamLogs() {
        synchronized(recentRamLines) {
            recentRamLines.clear()
        }
        for (path in listOf("/data/local/tmp/ndriver_diag.log", "/data/local/tmp/saned_diag.log")) {
            try {
                val f = File(path)
                if (f.exists()) f.writeText("")
            } catch (_: Throwable) {}
        }
    }

    fun resolveAnyContext(): Context? {
        OrderInterceptor.appContext?.let {
            cachedContext = it
            return it
        }
        OrderInterceptor.currentActivity?.let {
            val app = it.applicationContext ?: it
            cachedContext = app
            return app
        }
        cachedContext?.let { return it }
        return try {
            val atClass = Class.forName("android.app.ActivityThread")
            val currentAt = atClass.getMethod("currentActivityThread").invoke(null)
            val sysCtx = atClass.getMethod("getSystemContext").invoke(currentAt) as? Context
            if (sysCtx != null) cachedContext = sysCtx
            sysCtx
        } catch (_: Throwable) { null }
    }

    fun syncHookToggles(module: XposedModule? = null, prefs: SharedPreferences? = null) {
        if (module != null) xposedModule = module
        if (prefs != null) {
            try {
                hookEarlyCloaker = prefs.getBoolean("hook_early_cloaker", true)
                hookSecCloaker = prefs.getBoolean("hook_sec_cloaker", true)
                hookLocation = prefs.getBoolean("hook_location", true)
                hookDeviceSpoofer = prefs.getBoolean("hook_device_spoofer", true)
                hookOrders = prefs.getBoolean("hook_orders", true)
                hookBootstrapLoop = prefs.getBoolean("hook_bootstrap_loop", true)
                isLogCaptureEnabled = prefs.getBoolean("log_capture_enabled", true)
            } catch (_: Throwable) {}
        }
    }

    fun installCrashHandler(module: XposedModule? = null, phase: String = "init") {
        if (module != null) xposedModule = module
        if (!crashHandlerInstalled.compareAndSet(false, true)) return
        try {
            val prevHandler = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
                try {
                    if (PackageCloaker.isPromonThrowable(throwable) && thread.name != "main") {
                        deliverLogLineSync(
                            "WARN",
                            "CRASH-GUARD",
                            "Suppressed Promon background exception on ${thread.name}: ${throwable.javaClass.name}: ${throwable.message}"
                        )
                        return@setDefaultUncaughtExceptionHandler
                    }
                    deliverLogLineSync("CRASH", "Thread:${thread.name}", "Uncaught exception ($phase)", throwable, maxTraceLines = 24)
                } catch (_: Throwable) {}
                prevHandler?.uncaughtException(thread, throwable)
            }
            logStep("CRASH-GUARD", "N_Driver UncaughtExceptionHandler active ($phase) pid=${android.os.Process.myPid()} sdk=${android.os.Build.VERSION.SDK_INT}")
        } catch (_: Throwable) {}
    }

    private fun deliverLogLineSync(level: String, section: String, message: String, t: Throwable? = null, maxTraceLines: Int = 14, callTimeMs: Long = System.currentTimeMillis()) {
        if (!isLogCaptureEnabled && level != "CRASH") return
        try {
            val timeStr = SimpleDateFormat("HH:mm:ss.SSS", Locale.US).format(Date(callTimeMs))
            val errSuffix = if (t != null) {
                val sw = StringWriter()
                t.printStackTrace(PrintWriter(sw))
                val trace = sw.toString().lines().take(maxTraceLines).joinToString("\n  ")
                "\n  ↳ ${t.javaClass.name}: ${t.message ?: ""}\n  $trace"
            } else {
                ""
            }
            val line = "[$timeStr] [$level] [$section] $message$errSuffix"
            synchronized(recentRamLines) {
                for (subLine in line.lines()) {
                    if (subLine.isNotEmpty()) {
                        recentRamLines.addLast(subLine)
                        while (recentRamLines.size > MAX_RAM_LINES) {
                            recentRamLines.removeFirst()
                        }
                    }
                }
            }
            try {
                Log.d("NDriverDiag", line)
            } catch (_: Throwable) {}

            try {
                val tmpFile = File("/data/local/tmp/ndriver_diag.log")
                tmpFile.appendText(line + "\n")
                tmpFile.setReadable(true, false)
                tmpFile.setWritable(true, false)
            } catch (_: Throwable) {}

            val ctx = resolveAnyContext() ?: return
            var delivered = false
            try {
                val extras = Bundle().apply {
                    putString("log_line", line)
                }
                val res = ctx.contentResolver.call(providerUri, "appendDiagLog", line, extras)
                if (res != null && res.getBoolean("ok", false)) {
                    delivered = true
                }
            } catch (_: Throwable) {}

            if (!delivered) {
                try {
                    val intent = Intent("dev.saned.assistant.ACTION_DIAG_LOG").apply {
                        component = ComponentName("dev.jing.fixninja", "dev.saned.assistant.SanedReceiver")
                        addFlags(Intent.FLAG_INCLUDE_STOPPED_PACKAGES or Intent.FLAG_RECEIVER_FOREGROUND)
                        putExtra("log_line", line)
                    }
                    ctx.sendBroadcast(intent)
                } catch (_: Throwable) {}
            }
        } catch (_: Throwable) {}
    }

    private fun dispatchLogAsync(level: String, section: String, message: String, t: Throwable? = null) {
        if (!isLogCaptureEnabled) return
        val nowMs = System.currentTimeMillis()
        logExecutor.execute {
            deliverLogLineSync(level, section, message, t, maxTraceLines = 14, callTimeMs = nowMs)
        }
    }

    fun logStep(section: String, message: String) {
        dispatchLogAsync("STEP", section, message, null)
    }

    fun logWarn(section: String, message: String) {
        dispatchLogAsync("WARN", section, message, null)
    }

    fun logError(section: String, message: String, t: Throwable? = null) {
        dispatchLogAsync("ERR", section, message, t)
    }

    fun logCrash(threadName: String, t: Throwable) {
        deliverLogLineSync("CRASH", "Thread:$threadName", "Uncaught exception", t, maxTraceLines = 24)
    }
}
