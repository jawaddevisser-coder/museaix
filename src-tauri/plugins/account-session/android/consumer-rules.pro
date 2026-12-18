# SLOT-01: WorkManager instantiates the worker reflectively by class
# name; keep it and its (Context, WorkerParameters) constructor through
# R8 release minification.
-keep class com.ldjx.accountmanager.SlotKeeperWorker {
    <init>(android.content.Context, androidx.work.WorkerParameters);
}
