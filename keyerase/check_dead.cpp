# ==========================================
# Dead State Checker
# ==========================================
# system/security/keyerase/daemon/check_dead.cpp

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/properties.h>
#include <sys/stat.h>

int main() {
    // Check for dead state marker
    struct stat st;
    bool is_dead = (stat("/metadata/vold/keyerase_complete", &st) == 0) ||
                   (stat("/metadata/keystore/emergency_erased", &st) == 0);

    if (is_dead) {
        LOG(FATAL) << "DEVICE HAS BEEN EMERGENCY ERASED";

        // Set property to trigger halt
        android::base::SetProperty("persist.security.keyerase", "complete");

        // Write to kernel log (survives logcat clear)
        FILE* kmsg = fopen("/dev/kmsg", "w");
        if (kmsg) {
            fprintf(kmsg, "<0>keyerase: DEVICE IS DEAD - KEYS DESTROYED\n");
            fclose(kmsg);
        }

        return 1;
    }

    return 0;
}
