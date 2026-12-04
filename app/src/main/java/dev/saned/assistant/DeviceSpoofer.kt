package dev.saned.assistant

import android.content.ContentResolver
import android.content.SharedPreferences
import android.media.MediaDrm
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import io.github.libxposed.api.XposedInterface
import io.github.libxposed.api.XposedModule
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

object DeviceSpoofer {

    @Volatile var isMasterRunning: Boolean = true
    @Volatile var isSpoofAndroidId: Boolean = false
    @Volatile var spoofedAndroidId: String = ""

    private var remotePrefs: SharedPreferences? = null
    private val loggedOnce = ConcurrentHashMap.newKeySet<String>()
    private val lastLogTimeMs = ConcurrentHashMap<String, Long>()
    private const val LOG_THROTTLE_MS = 5_000L

    private fun logThrottled(tag: String, section: String, message: String, isWarn: Boolean = false) {
        val now = System.currentTimeMillis()
        val prev = lastLogTimeMs[tag] ?: 0L
        if (now - prev < LOG_THROTTLE_MS) return
        lastLogTimeMs[tag] = now
        if (isWarn) {
            DiagnosticLogger.logWarn(section, message)
        } else {
            DiagnosticLogger.logStep(section, message)
        }
    }

    private fun logOnce(tag: String, section: String, message: String) {
        if (loggedOnce.add(tag)) {
            DiagnosticLogger.logStep(section, message)
        }
    }

    fun initRemotePrefs(prefs: SharedPreferences) {
        remotePrefs = prefs
        syncFromPrefs()
        try {
            prefs.registerOnSharedPreferenceChangeListener { _, _ ->
                syncFromPrefs()
            }
        } catch (_: Throwable) {}
    }

    private fun syncFromPrefs() {
        remotePrefs?.let { p ->
            isMasterRunning = p.getBoolean("master_running", p.getBoolean("enabled", isMasterRunning))
            isSpoofAndroidId = p.getBoolean("spoof_android_id", isSpoofAndroidId)
            val sId = p.getString("spoofed_android_id", "")?.trim() ?: ""
            if (sId.isNotEmpty()) spoofedAndroidId = sId
        }
    }

    fun applySettingsBundle(b: Bundle) {
        isMasterRunning = b.getBoolean("master_running", b.getBoolean("enabled", isMasterRunning))
        isSpoofAndroidId = b.getBoolean("spoof_android_id", isSpoofAndroidId)
        val sId = b.getString("spoofed_android_id", "")?.trim() ?: ""
        if (sId.isNotEmpty()) spoofedAndroidId = sId
    }

    fun syncSettings(resolver: ContentResolver? = null) {
        syncFromPrefs()
        try {
            val activeResolver = resolver ?: DiagnosticLogger.resolveAnyContext()?.contentResolver
            if (activeResolver != null) {
                val b = activeResolver.call(Uri.parse("content://dev.jing.fixninja.XposedService"), "getSettings", null, null)
                if (b != null && !b.isEmpty) {
                    applySettingsBundle(b)
                }
            }
        } catch (_: Throwable) {}
        try {
            val f = File("/data/local/tmp/saned_config.json")
            if (f.exists()) {
                val json = JSONObject(f.readText())
                isMasterRunning = json.optBoolean("master_running", json.optBoolean("enabled", isMasterRunning))
                isSpoofAndroidId = json.optBoolean("spoof_android_id", isSpoofAndroidId)
                val sId = json.optString("spoofed_android_id", "").trim()
                if (sId.isNotEmpty()) spoofedAndroidId = sId
            }
        } catch (_: Throwable) {}
    }

    fun getEffectiveAndroidId(resolver: ContentResolver? = null): String {
        val clean = spoofedAndroidId.trim()
        return if (clean.isNotEmpty()) clean else "7a8b9c0d1e2f3456"
    }

    private fun sha256Short(bytes: ByteArray): String = try {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        digest.take(8).joinToString("") { "%02x".format(it) }
    } catch (_: Throwable) {
        "err"
    }

    /**
     * Diagnostic + Spoofing Hook for Device Identifiers:
     * 1. Hooks Settings.Secure.getString(ContentResolver, String) to log real ANDROID_ID,
     *    spoof status, license gate status, and any other Settings.Secure keys read by the app.
     * 2. Logs Settings.Global / Settings.System reads, GSF gservices queries,
     *    MediaDrm Widevine deviceUniqueId, and Firebase/Advertising IDs to pinpoint
     *    the exact identifier causing "This device is already linked to another account."
     */
    fun hook(module: XposedModule, classLoader: ClassLoader) {
        val featAllowedInit = try { OrderInterceptor.isAndroidIdFeatureAllowed() } catch (_: Throwable) { false }
        DiagnosticLogger.logStep(
            "DeviceSpoofer:Init",
            "master=$isMasterRunning spoofEnabled=$isSpoofAndroidId customId='$spoofedAndroidId' featAllowed=$featAllowedInit model=${Build.MANUFACTURER}/${Build.MODEL}"
        )

        // 1) Settings.Secure.getString (Primary ANDROID_ID hook + full key diagnostics)
        try {
            val mGetString = Settings.Secure::class.java.getDeclaredMethod(
                "getString",
                ContentResolver::class.java,
                String::class.java
            )
            module.hook(mGetString).intercept(object : XposedInterface.Hooker {
                override fun intercept(chain: XposedInterface.Chain): Any? {
                    val key = chain.args.getOrNull(1) as? String
                    val origVal = chain.proceed() as? String

                    if ("android_id" == key) {
                        val featAllowed = try { OrderInterceptor.isAndroidIdFeatureAllowed() } catch (_: Throwable) { false }
                        val canSpoof = isMasterRunning && isSpoofAndroidId && spoofedAndroidId.isNotEmpty() && featAllowed
                        val returned = if (canSpoof) spoofedAndroidId else origVal

                        logThrottled(
                            tag = "secure_android_id_${canSpoof}_$returned",
                            section = "DeviceSpoofer:ANDROID_ID",
                            message = "orig='$origVal' -> returned='$returned' | active=$canSpoof (master=$isMasterRunning, toggle=$isSpoofAndroidId, custom='$spoofedAndroidId', featAllowed=$featAllowed)",
                            isWarn = !canSpoof && isSpoofAndroidId
                        )
                        return returned
                    } else if (!key.isNullOrBlank()) {
                        logOnce(
                            tag = "secure_key_$key",
                            section = "DeviceSpoofer:SecureKey",
                            message = "App read Settings.Secure['$key'] = '$origVal'"
                        )
                    }
                    return origVal
                }
            })
        } catch (t: Throwable) {
            DiagnosticLogger.logError("DeviceSpoofer", "Failed to hook Settings.Secure.getString", t)
        }

        // 2) Settings.Global.getString (detects if app reads android_id or device_name from Global)
        try {
            val mGlobalGetString = Settings.Global::class.java.getDeclaredMethod(
                "getString",
                ContentResolver::class.java,
                String::class.java
            )
            module.hook(mGlobalGetString).intercept(object : XposedInterface.Hooker {
                override fun intercept(chain: XposedInterface.Chain): Any? {
                    val key = chain.args.getOrNull(1) as? String
                    val res = chain.proceed() as? String
                    if (key != null && (key.contains("id", ignoreCase = true) || key.contains("device", ignoreCase = true) || key.contains("serial", ignoreCase = true))) {
                        logOnce("global_$key", "DeviceSpoofer:GlobalKey", "App read Settings.Global['$key'] = '$res'")
                    }
                    return res
                }
            })
        } catch (_: Throwable) {}

        // 3) ContentResolver.query (detects GSF ID queries: content://com.google.android.gsf.gservices)
        try {
            val mQuery = ContentResolver::class.java.getDeclaredMethod(
                "query",
                Uri::class.java,
                Array<String>::class.java,
                String::class.java,
                Array<String>::class.java,
                String::class.java
            )
            module.hook(mQuery).intercept(object : XposedInterface.Hooker {
                override fun intercept(chain: XposedInterface.Chain): Any? {
                    val uri = chain.args.getOrNull(0) as? Uri
                    val uriStr = uri?.toString() ?: ""
                    if (uriStr.contains("gservices", ignoreCase = true) || uriStr.contains("gsf", ignoreCase = true)) {
                        val selArgs = (chain.args.getOrNull(3) as? Array<*>)?.joinToString(",") ?: ""
                        logOnce("gsf_$selArgs", "DeviceSpoofer:GSF", "App queried GSF URI='$uriStr' args=[$selArgs]")
                    }
                    return chain.proceed()
                }
            })
        } catch (_: Throwable) {}

        // 4) MediaDrm.getPropertyByteArray (detects Widevine Hardware Device Unique ID)
        try {
            val mDrmBytes = MediaDrm::class.java.getDeclaredMethod(
                "getPropertyByteArray",
                String::class.java
            )
            module.hook(mDrmBytes).intercept(object : XposedInterface.Hooker {
                override fun intercept(chain: XposedInterface.Chain): Any? {
                    val prop = chain.args.getOrNull(0) as? String
                    val res = chain.proceed() as? ByteArray
                    if (prop == MediaDrm.PROPERTY_DEVICE_UNIQUE_ID && res != null) {
                        logOnce(
                            "widevine_id",
                            "DeviceSpoofer:Widevine",
                            "App read MediaDrm.deviceUniqueId! len=${res.size} sha256_prefix=${sha256Short(res)}"
                        )
                    }
                    return res
                }
            })
        } catch (_: Throwable) {}

        // 5) Firebase Installations ID (detects if app binds device via FID)
        try {
            val fidClass = Class.forName("com.google.firebase.installations.FirebaseInstallations", false, classLoader)
            val mGetId = fidClass.getDeclaredMethod("getId")
            module.hook(mGetId).intercept(object : XposedInterface.Hooker {
                override fun intercept(chain: XposedInterface.Chain): Any? {
                    logOnce("firebase_fid", "DeviceSpoofer:Firebase", "App called FirebaseInstallations.getId()")
                    return chain.proceed()
                }
            })
        } catch (_: Throwable) {}

        // 6) Google Advertising ID (AAID)
        try {
            val aaidClass = Class.forName("com.google.android.gms.ads.identifier.AdvertisingIdClient", false, classLoader)
            for (m in aaidClass.declaredMethods) {
                if (m.name == "getAdvertisingIdInfo") {
                    module.hook(m).intercept(object : XposedInterface.Hooker {
                        override fun intercept(chain: XposedInterface.Chain): Any? {
                            logOnce("aaid_read", "DeviceSpoofer:AAID", "App called AdvertisingIdClient.getAdvertisingIdInfo()")
                            return chain.proceed()
                        }
                    })
                }
            }
        } catch (_: Throwable) {}
    }
}
