// system/vold/KeyStorage.cpp - ADD these functions

#include "KeyStorage.h"
#include <android-base/logging.h>
#include <fscrypt/fscrypt.h>
#include <keyutils.h>

namespace android {
namespace vold {

// Permanently destroy user encryption keys
bool destroyUserStorageKeys(userid_t userId) {
    LOG(WARNING) << "Destroying storage keys for user " << userId;
    
    // 1. Evict keys from kernel keyring
    if (!evictKey(userId)) {
        LOG(ERROR) << "Failed to evict keys for user " << userId;
    }
    
    // 2. Delete key files from disk
    std::string ce_key_path = getUserCeKeyPath(userId);
    std::string de_key_path = getUserDeKeyPath(userId);
    
    if (unlink(ce_key_path.c_str()) != 0) {
        PLOG(ERROR) << "Failed to delete CE key file: " << ce_key_path;
    }
    
    if (unlink(de_key_path.c_str()) != 0) {
        PLOG(ERROR) << "Failed to delete DE key file: " << de_key_path;
    }
    
    // 3. Destroy the actual hardware-backed keys via keystore2
    destroyFBEHardwareKeys(userId);
    
    // 4. Mark user as permanently locked
    android::base::SetProperty(
        "vold.user." + std::to_string(userId) + ".keys_destroyed", "1");
    
    return true;
}

bool evictKey(userid_t userId) {
    // Evict CE key
    std::string ce_ref = getKeystoreRef(userId, false);
    if (!ce_ref.empty()) {
        if (!fscrypt_evict_key(ce_ref)) {
            LOG(ERROR) << "Failed to evict CE key ref: " << ce_ref;
            return false;
        }
    }
    
    // Evict DE key  
    std::string de_ref = getKeystoreRef(userId, true);
    if (!de_ref.empty()) {
        if (!fscrypt_evict_key(de_ref)) {
            LOG(ERROR) << "Failed to evict DE key ref: " << de_ref;
            return false;
        }
    }
    
    return true;
}

// Helper to destroy hardware-backed FBE keys
void destroyFBEHardwareKeys(userid_t userId) {
    // Get keystore2 service
    auto keystoreService = getKeystoreService();
    if (keystoreService == nullptr) {
        LOG(ERROR) << "Cannot get keystore2 service";
        return;
    }
    
    // Build key descriptors for FBE keys
    KeyDescriptor ceKeyDesc;
    ceKeyDesc.domain = Domain::SELINUX;
    ceKeyDesc.nspace = FBE_CE_KEY_NAMESPACE;
    ceKeyDesc.alias = "fbe_ce_user_" + std::to_string(userId);
    
    KeyDescriptor deKeyDesc;
    deKeyDesc.domain = Domain::SELINUX;
    deKeyDesc.nspace = FBE_DE_KEY_NAMESPACE;
    deKeyDesc.alias = "fbe_de_user_" + std::to_string(userId);
    
    // Delete keys from keystore2/KeyMint
    auto status = keystoreService->deleteKey(ceKeyDesc);
    if (!status.isOk()) {
        LOG(ERROR) << "Failed to delete CE hardware key: " << status.toString8();
    }
    
    status = keystoreService->deleteKey(deKeyDesc);
    if (!status.isOk()) {
        LOG(ERROR) << "Failed to delete DE hardware key: " << status.toString8();
    }
    
    LOG(WARNING) << "FBE hardware keys destroyed for user " << userId;
}

// Call from kernel keyring
bool fscrypt_evict_key(const std::string& ref) {
    // Use FS_IOC_REMOVE_ENCRYPTION_KEY ioctl
    // This requires opening a file on the encrypted filesystem
    
    const char* path = "/data"; // Adjust for your encrypted partition
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        PLOG(ERROR) << "Failed to open " << path;
        return false;
    }
    
    struct fscrypt_remove_key_arg arg;
    memset(&arg, 0, sizeof(arg));
    
    // Parse ref (hex string) to bytes
    if (ref.length() != FSCRYPT_KEY_IDENTIFIER_SIZE * 2) {
        LOG(ERROR) << "Invalid key ref length";
        close(fd);
        return false;
    }
    
    for (size_t i = 0; i < FSCRYPT_KEY_IDENTIFIER_SIZE; i++) {
        sscanf(ref.c_str() + i * 2, "%2hhx", &arg.key_spec.u.identifier[i]);
    }
    
    arg.key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
    
    if (ioctl(fd, FS_IOC_REMOVE_ENCRYPTION_KEY, &arg) != 0) {
        PLOG(ERROR) << "FS_IOC_REMOVE_ENCRYPTION_KEY failed";
        close(fd);
        return false;
    }
    
    close(fd);
    
    if (arg.removal_status_flags & FSCRYPT_KEY_REMOVAL_STATUS_FLAG_OTHER_USERS) {
        LOG(WARNING) << "Key still in use by other users";
        return false;
    }
    
    LOG(INFO) << "Successfully evicted key: " << ref;
    return true;
}

// Helper functions
std::string getUserCeKeyPath(userid_t userId) {
    return StringPrintf("/data/system/users/%d/ce_key", userId);
}

std::string getUserDeKeyPath(userid_t userId) {
    return StringPrintf("/data/system/users/%d/de_key", userId);
}

std::string getKeystoreRef(userid_t userId, bool isDE) {
    // Read key reference from kernel keyring or metadata
    // This is implementation-specific
    std::string refPath = StringPrintf("/data/system/users/%d/%s_ref", 
                                       userId, isDE ? "de" : "ce");
    
    std::string ref;
    if (!android::base::ReadFileToString(refPath, &ref)) {
        LOG(ERROR) << "Failed to read key ref from " << refPath;
        return "";
    }
    
    return android::base::Trim(ref);
}

} // namespace vold
} // namespace android
