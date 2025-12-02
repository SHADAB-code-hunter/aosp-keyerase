// system/security/keystore2/src/emergency_erase.rs

use android_hardware_security_keymint::aidl::android::hardware::security::keymint::{
    IKeyMintDevice::IKeyMintDevice, SecurityLevel::SecurityLevel,
};
use android_system_keystore2::aidl::android::system::keystore2::{
    Domain::Domain, KeyDescriptor::KeyDescriptor,
};
use anyhow::{Context, Result};
use keystore2_selinux as selinux;

/// Emergency key erasure - destroys all keys in keystore
pub fn emergency_delete_all_keys(
    db: &mut KeystoreDB,
    keymint_devices: &[Arc<dyn IKeyMintDevice>],
) -> Result<u32> {
    
    // 1. Check authorization - only allow from privileged contexts
    if !is_emergency_erase_authorized()? {
        return Err(anyhow::anyhow!("Unauthorized emergency erase attempt"));
    }
    
    log::warn!("EMERGENCY KEY ERASE INITIATED");
    
    let mut deleted_count = 0u32;
    
    // 2. Enumerate all keys across all domains and namespaces
    let all_keys = enumerate_all_keys(db)?;
    
    log::info!("Found {} keys to delete", all_keys.len());
    
    // 3. Delete each key from hardware
    for key_desc in all_keys.iter() {
        match delete_key_internal(db, key_desc, keymint_devices) {
            Ok(_) => {
                deleted_count += 1;
                log::debug!("Deleted key: {:?}", key_desc.alias);
            }
            Err(e) => {
                log::error!("Failed to delete key {:?}: {}", key_desc.alias, e);
                // Continue with other keys even if one fails
            }
        }
    }
    
    // 4. Wipe database entries
    db.wipe_all_keys()?;
    
    // 5. Mark keystore as permanently disabled
    set_keystore_dead_state()?;
    
    log::warn!("EMERGENCY ERASE COMPLETE: {} keys destroyed", deleted_count);
    
    Ok(deleted_count)
}

/// Check if caller is authorized for emergency erase
fn is_emergency_erase_authorized() -> Result<bool> {
    let calling_uid = selinux::getcon()
        .context("Failed to get SELinux context")?;
    
    // Only allow from keyerase_daemon domain or system_server in emergency mode
    if calling_uid.contains("keyerase_daemon") || 
       calling_uid.contains("system_server") {
        
        // Additional check: verify emergency mode flag
        let emergency_prop = android_system_properties::read("persist.security.emergency_erase");
        if emergency_prop == Some("active".to_string()) {
            return Ok(true);
        }
    }
    
    Ok(false)
}

/// Enumerate all keys in the database
fn enumerate_all_keys(db: &KeystoreDB) -> Result<Vec<KeyDescriptor>> {
    let mut keys = Vec::new();
    
    // Query all domains
    for domain in &[Domain::APP, Domain::SELINUX, Domain::GRANT, Domain::KEY_ID] {
        match db.list_keys_for_domain(*domain, -1) {
            Ok(domain_keys) => {
                keys.extend(domain_keys);
            }
            Err(e) => {
                log::error!("Failed to list keys for domain {:?}: {}", domain, e);
            }
        }
    }
    
    Ok(keys)
}

/// Internal key deletion with hardware backend
fn delete_key_internal(
    db: &mut KeystoreDB,
    key_desc: &KeyDescriptor,
    keymint_devices: &[Arc<dyn IKeyMintDevice>],
) -> Result<()> {
    
    // 1. Load key metadata
    let key_entry = db.load_key_entry(key_desc)?;
    
    // 2. Determine security level
    let security_level = key_entry.security_level();
    
    // 3. Get appropriate KeyMint device
    let keymint = keymint_devices
        .iter()
        .find(|dev| dev.getHardwareInfo().securityLevel == security_level)
        .context("KeyMint device not found for security level")?;
    
    // 4. Call hardware deleteKey
    let key_blob = key_entry.key_blob_info()
        .context("No key blob")?
        .key_blob;
    
    match keymint.deleteKey(&key_blob) {
        Ok(_) => {
            log::info!("Hardware key deleted successfully");
        }
        Err(e) => {
            log::error!("Hardware deleteKey failed: {:?}", e);
            // Continue anyway - remove from DB
        }
    }
    
    // 5. Delete from database
    db.unbind_key(key_desc)?;
    
    Ok(())
}

/// Set persistent flag that keystore is dead
fn set_keystore_dead_state() -> Result<()> {
    // Write marker file
    std::fs::write(
        "/metadata/keystore/emergency_erased",
        b"KEYS_DESTROYED"
    )?;
    
    // Set system property
    android_system_properties::write("persist.keystore.state", "dead")?;
    
    Ok(())
}

/// Check if keystore is in dead state (called on boot)
pub fn is_keystore_dead() -> bool {
    std::path::Path::new("/metadata/keystore/emergency_erased").exists()
}

// ============ AIDL Interface Addition ============

// Add to IKeystoreService.aidl:
/*
interface IKeystoreService {
    ...existing methods...
    
    // Emergency key erasure - requires special permission
    int emergencyDeleteAllKeys();
}
*/

// Implementation in service.rs:
impl IKeystoreService for KeystoreService {
    fn emergencyDeleteAllKeys(&self) -> binder::Result<i32> {
        let mut db = self.db.lock().unwrap();
        
        match emergency_delete_all_keys(
            &mut db,
            &self.keymint_devices
        ) {
            Ok(count) => Ok(count as i32),
            Err(e) => {
                log::error!("Emergency delete failed: {}", e);
                Err(binder::Status::new_service_specific_error(
                    ErrorCode::SYSTEM_ERROR as i32,
                    Some(&CString::new(format!("{}", e)).unwrap()),
                ))
            }
        }
    }
}
