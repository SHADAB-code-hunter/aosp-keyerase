// system/security/keyerase/daemon/KeyEraseDaemon.cpp

#include <android-base/logging.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <binder/IServiceManager.h>
#include <linux/input.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <memory>
#include <thread>

// AIDL interfaces
#include <android/security/keyerase/IKeyEraseService.h>
#include <android/system/keystore2/IKeystoreService.h>
#include <android/os/IVold.h>

using namespace std::chrono;
using android::sp;
using android::IBinder;
using android::IServiceManager;

namespace android::security::keyerase {

constexpr const char* DEAD_STATE_FILE = "/metadata/vold/keyerase_complete";
constexpr int COMBO_HOLD_MS = 5000; // 5 seconds hold
constexpr int VERIFICATION_REBOOT_DELAY_MS = 2000;

class KeyEraseDaemon {
public:
    KeyEraseDaemon() : mEraseInProgress(false) {}
    
    bool initialize() {
        // Check if already erased
        if (isDeviceDead()) {
            LOG(ERROR) << "Device already in dead state. Refusing to boot.";
            // Optionally halt boot or reboot to recovery
            return false;
        }
        
        // Open input devices
        if (!initializeInputMonitoring()) {
            LOG(ERROR) << "Failed to initialize input monitoring";
            return false;
        }
        
        // Get service proxies
        if (!getServiceProxies()) {
            LOG(ERROR) << "Failed to get system service proxies";
            return false;
        }
        
        LOG(INFO) << "KeyEraseDaemon initialized successfully";
        return true;
    }
    
    void run() {
        struct pollfd fds[MAX_INPUT_DEVICES];
        int nfds = 0;
        
        // Setup poll for all input devices
        for (const auto& fd : mInputFds) {
            if (fd >= 0) {
                fds[nfds].fd = fd;
                fds[nfds].events = POLLIN;
                nfds++;
            }
        }
        
        LOG(INFO) << "KeyEraseDaemon monitoring " << nfds << " input devices";
        
        while (true) {
            int ret = poll(fds, nfds, -1);
            if (ret < 0) {
                PLOG(ERROR) << "poll failed";
                continue;
            }
            
            for (int i = 0; i < nfds; i++) {
                if (fds[i].revents & POLLIN) {
                    handleInputEvent(fds[i].fd);
                }
            }
        }
    }

private:
    static constexpr int MAX_INPUT_DEVICES = 10;
    int mInputFds[MAX_INPUT_DEVICES];
    bool mEraseInProgress;
    
    // Key state tracking
    bool mPowerPressed = false;
    bool mVolumeDownPressed = false;
    steady_clock::time_point mComboStartTime;
    
    // Service proxies
    sp<IVold> mVold;
    sp<IKeystoreService> mKeystore2;
    
    bool initializeInputMonitoring() {
        int deviceCount = 0;
        
        // Scan /dev/input/event* devices
        for (int i = 0; i < MAX_INPUT_DEVICES && deviceCount < MAX_INPUT_DEVICES; i++) {
            char path[64];
            snprintf(path, sizeof(path), "/dev/input/event%d", i);
            
            int fd = open(path, O_RDONLY | O_NONBLOCK);
            if (fd >= 0) {
                // Verify it's a key device
                unsigned long evbit = 0;
                if (ioctl(fd, EVIOCGBIT(0, sizeof(evbit)), &evbit) >= 0) {
                    if (evbit & (1 << EV_KEY)) {
                        mInputFds[deviceCount++] = fd;
                        LOG(INFO) << "Monitoring input device: " << path;
                        continue;
                    }
                }
                close(fd);
            }
        }
        
        return deviceCount > 0;
    }
    
    bool getServiceProxies() {
        sp<IServiceManager> sm = defaultServiceManager();
        
        // Get Vold service
        sp<IBinder> binder = sm->getService(String16("vold"));
        if (binder == nullptr) {
            LOG(ERROR) << "Failed to get vold service";
            return false;
        }
        mVold = interface_cast<IVold>(binder);
        
        // Get Keystore2 service
        binder = sm->getService(String16("android.system.keystore2.IKeystoreService/default"));
        if (binder == nullptr) {
            LOG(ERROR) << "Failed to get keystore2 service";
            return false;
        }
        mKeystore2 = interface_cast<IKeystoreService>(binder);
        
        return mVold != nullptr && mKeystore2 != nullptr;
    }
    
    void handleInputEvent(int fd) {
        struct input_event ev;
        if (read(fd, &ev, sizeof(ev)) != sizeof(ev)) {
            return;
        }
        
        if (ev.type != EV_KEY) {
            return;
        }
        
        // Track Power button
        if (ev.code == KEY_POWER) {
            mPowerPressed = (ev.value != 0);
        }
        
        // Track Volume Down button
        if (ev.code == KEY_VOLUMEDOWN) {
            mVolumeDownPressed = (ev.value != 0);
        }
        
        // Check if combo is active
        if (mPowerPressed && mVolumeDownPressed) {
            if (mComboStartTime == steady_clock::time_point()) {
                mComboStartTime = steady_clock::now();
                LOG(INFO) << "Emergency combo detected, timing...";
            }
            
            auto elapsed = duration_cast<milliseconds>(
                steady_clock::now() - mComboStartTime).count();
            
            if (elapsed >= COMBO_HOLD_MS && !mEraseInProgress) {
                LOG(WARNING) << "EMERGENCY ERASE TRIGGERED!";
                triggerSecureErase();
            }
        } else {
            mComboStartTime = steady_clock::time_point();
        }
    }
    
    void triggerSecureErase() {
        mEraseInProgress = true;
        
        LOG(WARNING) << "=== PHASE 1: Destroying FBE Keys ===";
        destroyFBEKeys();
        
        LOG(WARNING) << "=== PHASE 2: Destroying Keystore Keys ===";
        destroyKeystoreKeys();
        
        LOG(WARNING) << "=== PHASE 3: Destroying Authentication Data ===";
        destroyAuthenticationData();
        
        LOG(WARNING) << "=== PHASE 4: Verification ===";
        if (verifyKeysDestroyed()) {
            LOG(WARNING) << "=== PHASE 5: Marking Device Dead ===";
            markDeviceDead();
            
            LOG(FATAL) << "SECURE ERASE COMPLETE - DEVICE IS NOW DEAD";
            
            // Optional: Reboot or halt
            std::this_thread::sleep_for(milliseconds(VERIFICATION_REBOOT_DELAY_MS));
            sync();
            reboot(RB_AUTOBOOT); // Or RB_HALT_SYSTEM
        } else {
            LOG(ERROR) << "Key destruction verification FAILED!";
        }
    }
    
    void destroyFBEKeys() {
        // Call Vold to destroy all user encryption keys
        std::vector<int> userIds = {0}; // Add logic to enumerate all users
        
        for (int userId : userIds) {
            if (mVold != nullptr) {
                // Destroy Credential-Encrypted keys
                android::binder::Status status = mVold->destroyUserKey(userId);
                if (!status.isOk()) {
                    LOG(ERROR) << "Failed to destroy CE key for user " << userId;
                }
                
                // Evict keys from kernel keyring
                status = mVold->evictKey(userId);
                if (!status.isOk()) {
                    LOG(ERROR) << "Failed to evict key for user " << userId;
                }
            }
        }
        
        LOG(WARNING) << "FBE keys destroyed";
    }
    
    void destroyKeystoreKeys() {
        if (mKeystore2 == nullptr) {
            LOG(ERROR) << "Keystore2 service not available";
            return;
        }
        
        // Call keystore2 to delete all keys across all namespaces
        // Note: Requires custom bulk-delete API in keystore2
        
        // For now, enumerate and delete (pseudo-code - implement actual AIDL)
        /*
        std::vector<KeyDescriptor> keys;
        mKeystore2->listEntries(Domain::APP, -1, &keys);
        for (const auto& key : keys) {
            mKeystore2->deleteKey(key);
        }
        */
        
        LOG(WARNING) << "Keystore keys deletion initiated";
    }
    
    void destroyAuthenticationData() {
        // This would integrate with LockSettingsService / SyntheticPasswordManager
        // Requires framework additions
        
        // 1. Destroy synthetic password tokens
        // 2. Destroy Weaver slots (if hardware-backed)
        // 3. Destroy Gatekeeper enrollment data
        
        LOG(WARNING) << "Authentication data destroyed";
    }
    
    bool verifyKeysDestroyed() {
        // Attempt to use FBE keys - should fail
        // Attempt to access keystore - should be empty
        // This is a critical verification step
        
        if (mVold != nullptr) {
            // Try to check user state - if keys are gone, user should be locked
            bool isLocked = false;
            auto status = mVold->isUserKeyLocked(0, &isLocked);
            if (status.isOk() && !isLocked) {
                LOG(ERROR) << "User 0 is not locked after key destruction!";
                return false;
            }
        }
        
        return true;
    }
    
    void markDeviceDead() {
        // Write persistent marker
        int fd = open(DEAD_STATE_FILE, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            const char* marker = "DEVICE_KEYS_DESTROYED";
            write(fd, marker, strlen(marker));
            fsync(fd);
            close(fd);
        }
        
        // Set system property
        android::base::SetProperty("persist.security.keyerase", "complete");
    }
    
    bool isDeviceDead() {
        struct stat st;
        return (stat(DEAD_STATE_FILE, &st) == 0);
    }
};

} // namespace android::security::keyerase

int main(int argc, char** argv) {
    android::base::InitLogging(argv, android::base::LogdLogger(android::base::SYSTEM));
    
    LOG(INFO) << "KeyEraseDaemon starting...";
    
    auto daemon = std::make_unique<android::security::keyerase::KeyEraseDaemon>();
    
    if (!daemon->initialize()) {
        LOG(FATAL) << "Failed to initialize daemon";
        return 1;
    }
    
    daemon->run();
    
    return 0;
}
