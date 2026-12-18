package com.ldjx.accountmanager

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.Configuration
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * SLOT-01 Slot Keeper (Android).
 *
 * Opt-in periodic background check of account-slot health. The app hands
 * over a non-secret snapshot (alias, provider label, logged-out flag,
 * quota-depleted flag, cookie expiry) whenever the user toggles the
 * setting and on every app start while enabled. This worker only
 * evaluates that snapshot locally — it cannot refresh sessions or quota,
 * which need the app, webviews and credentials.
 *
 * Android limits, by design:
 * - WorkManager periodic work, minimum interval 15 minutes (enforced by
 *   Android and clamped again here).
 * - Battery-not-low constraint; no wake lock held by us, no foreground
 *   service. Doze / battery saver / app standby may delay runs; a run
 *   is never guaranteed on time.
 * - A notification is posted only when the set of problems changes, so
 *   the user is not spammed every interval for the same issue.
 */
internal object SlotKeeper {
    private const val PREFS_NAME = "maam_slot_keeper"
    private const val KEY_ENABLED = "enabled"
    private const val KEY_INTERVAL_MINS = "interval_mins"
    private const val KEY_ACCOUNTS_JSON = "accounts_json"
    private const val KEY_LAST_RUN_MS = "last_run_ms"
    private const val KEY_LAST_RESULT = "last_result"
    private const val KEY_LAST_NOTIFIED_SIGNATURE = "last_notified_signature"
    private const val KEY_CONFIGURED_AT_MS = "configured_at_ms"
    private const val UNIQUE_WORK_NAME = "museaix-slot-keeper"
    private const val CHANNEL_ID = "slot_keeper"
    private const val NOTIFICATION_ID = 7101
    private const val COOKIE_WARN_WINDOW_MS = 24L * 3600L * 1000L

    fun clampIntervalMins(mins: Int): Int = mins.coerceIn(15, 24 * 60)

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /**
     * Lazy WorkManager access. The App Startup initializer is removed
     * from the manifest (see AndroidManifest.xml) so an opt-in feature
     * has no process-start footprint; WorkManager is initialized here,
     * on first actual use, and any failure surfaces as a rejected
     * toggle command instead of a launch crash.
     */
    private fun workManager(context: Context): WorkManager {
        val appContext = context.applicationContext
        return try {
            WorkManager.getInstance(appContext)
        } catch (e: IllegalStateException) {
            WorkManager.initialize(appContext, Configuration.Builder().build())
            WorkManager.getInstance(appContext)
        }
    }

    fun configure(context: Context, enabled: Boolean, intervalMins: Int, accountsJson: String) {
        val interval = clampIntervalMins(intervalMins)
        prefs(context).edit()
            .putBoolean(KEY_ENABLED, enabled)
            .putInt(KEY_INTERVAL_MINS, interval)
            .putString(KEY_ACCOUNTS_JSON, if (enabled) accountsJson else "[]")
            .putLong(KEY_CONFIGURED_AT_MS, System.currentTimeMillis())
            .apply()
        val workManager = workManager(context)
        if (!enabled) {
            workManager.cancelUniqueWork(UNIQUE_WORK_NAME)
            return
        }
        val request = PeriodicWorkRequestBuilder<SlotKeeperWorker>(
            interval.toLong(), TimeUnit.MINUTES,
        )
            .setConstraints(
                Constraints.Builder()
                    .setRequiresBatteryNotLow(true)
                    .build(),
            )
            .addTag(UNIQUE_WORK_NAME)
            .build()
        // UPDATE keeps the existing schedule anchor when only the
        // snapshot changed; a changed interval takes effect from the
        // next period. Either way Android may delay runs (Doze).
        workManager.enqueueUniquePeriodicWork(
            UNIQUE_WORK_NAME,
            ExistingPeriodicWorkPolicy.UPDATE,
            request,
        )
    }

    fun status(context: Context): JSONObject {
        val p = prefs(context)
        val enabled = p.getBoolean(KEY_ENABLED, false)
        val interval = clampIntervalMins(p.getInt(KEY_INTERVAL_MINS, 60))
        val lastRun = p.getLong(KEY_LAST_RUN_MS, 0L)
        val configuredAt = p.getLong(KEY_CONFIGURED_AT_MS, 0L)
        val anchor = maxOf(lastRun, configuredAt)
        return JSONObject().apply {
            put("enabled", enabled)
            put("intervalMins", interval)
            put("lastRunMs", if (lastRun > 0L) lastRun else JSONObject.NULL)
            put("lastResult", p.getString(KEY_LAST_RESULT, null) ?: JSONObject.NULL)
            // Estimate only: WorkManager/Doze may run later than this.
            put(
                "nextRunEstimateMs",
                if (enabled && anchor > 0L) anchor + interval * 60_000L else JSONObject.NULL,
            )
        }
    }

    /** Returns a human summary + problem signature for the snapshot. */
    internal fun evaluate(accountsJson: String, nowMs: Long): Pair<String, String> {
        val accounts = try {
            JSONArray(accountsJson)
        } catch (_: Throwable) {
            JSONArray()
        }
        val problems = mutableListOf<String>()
        for (i in 0 until accounts.length()) {
            val acc = accounts.optJSONObject(i) ?: continue
            val alias = acc.optString("alias").ifBlank { "?" }
            val provider = acc.optString("providerLabel")
            val label = if (provider.isBlank()) alias else "$provider · $alias"
            when {
                acc.optBoolean("loggedOut") ->
                    problems += "$label: sesi kedaluwarsa"
                acc.optBoolean("quotaDepleted") ->
                    problems += "$label: kuota habis"
                else -> {
                    val exp = acc.optLong("cookieExpiresAtMs", 0L)
                    if (exp in 1..nowMs) {
                        problems += "$label: cookie kedaluwarsa"
                    } else if (exp > nowMs && exp - nowMs <= COOKIE_WARN_WINDOW_MS) {
                        problems += "$label: cookie kedaluwarsa <24 jam"
                    }
                }
            }
        }
        val summary = if (problems.isEmpty()) {
            "Semua slot sehat (${accounts.length()} akun diperiksa)"
        } else {
            problems.joinToString("; ")
        }
        return summary to problems.joinToString("|")
    }

    internal fun runCheck(context: Context): Boolean {
        val p = prefs(context)
        if (!p.getBoolean(KEY_ENABLED, false)) return true
        val now = System.currentTimeMillis()
        val (summary, signature) = evaluate(p.getString(KEY_ACCOUNTS_JSON, "[]") ?: "[]", now)
        p.edit()
            .putLong(KEY_LAST_RUN_MS, now)
            .putString(KEY_LAST_RESULT, summary)
            .apply()
        if (signature.isNotEmpty() && signature != p.getString(KEY_LAST_NOTIFIED_SIGNATURE, "")) {
            if (postNotification(context, summary)) {
                p.edit().putString(KEY_LAST_NOTIFIED_SIGNATURE, signature).apply()
            }
        } else if (signature.isEmpty()) {
            // Problems cleared: allow a fresh notification next time.
            p.edit().putString(KEY_LAST_NOTIFIED_SIGNATURE, "").apply()
        }
        return true
    }

    private fun postNotification(context: Context, body: String): Boolean {
        val appContext = context.applicationContext
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(appContext, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return false
        }
        val manager = appContext.getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) {
            manager?.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "Slot Keeper",
                    NotificationManager.IMPORTANCE_DEFAULT,
                ).apply {
                    description = "Peringatan kesehatan slot akun MuseAIX"
                },
            )
        }
        val launchIntent = appContext.packageManager
            .getLaunchIntentForPackage(appContext.packageName)
            ?.apply { flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP }
        val pendingIntent = launchIntent?.let {
            PendingIntent.getActivity(
                appContext,
                NOTIFICATION_ID,
                it,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }
        val notification = NotificationCompat.Builder(appContext, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("MuseAIX Slot Keeper")
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setAutoCancel(true)
            .apply { if (pendingIntent != null) setContentIntent(pendingIntent) }
            .build()
        return try {
            NotificationManagerCompat.from(appContext).notify(NOTIFICATION_ID, notification)
            true
        } catch (_: SecurityException) {
            false
        }
    }
}

class SlotKeeperWorker(
    context: Context,
    params: WorkerParameters,
) : Worker(context, params) {
    override fun doWork(): Result {
        return try {
            if (SlotKeeper.runCheck(applicationContext)) Result.success() else Result.retry()
        } catch (_: Throwable) {
            // Never crash-loop in background; next period tries again.
            Result.success()
        }
    }
}
