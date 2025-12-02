### 2.2 False Positive Prevention Test
```
Test: Ensure accidental presses don't trigger erase

Scenarios:
1. Press Power + Volume Down for 1 second (release)
   Expected: No erase (shows screenshot UI or similar)

2. Press Power + Volume Down for 4 seconds (release)
   Expected: No erase (too short)

3. Press Power, then Volume Down (not simultaneous)
   Expected: No erase

4. Press Power + Volume Up (wrong combo)
   Expected: No erase

All scenarios must NOT trigger emergency erase.
```

## Phase 3: Security Verification

### 3.1 Data Recovery Attempts
```bash
# After emergency erase, attempt all recovery methods:

# 1. Normal boot
adb reboot
# Expected: Boot halts

# 2. Force boot with property override
adb root
adb shell setprop persist.security.keyerase ""
adb reboot
# Expected: Dead state marker still exists, boot still halts

# 3. Mount data partition from recovery
adb reboot recovery
adb shell mount /data
adb shell ls /data/user/0/
# Expected: Files exist but are encrypted (gibberish)

# 4. Attempt key reconstruction
adb shell cat /metadata/vold/keyerase_complete
# Expected: File exists with "DEVICE_KEYS_DESTROYED"

# 5. Check hardware key destruction
adb shell keystore_cli list
# Expected: Empty or service unavailable

# 6. Forensic check - cold boot attack
# Power off device, cool in freezer, extract RAM
# Expected: Keys not present in RAM (were zeroized)
```

### 3.2 Rollback Resistance Test
```bash
# Attempt to downgrade to pre-erase state

# 1. Flash old boot.img without dead state marker
fastboot flash boot boot_old.img
fastboot reboot
# Expected: Keystore/Vold still report keys missing

# 2. Clear userdata (factory reset)
fastboot -w
fastboot reboot
# Expected: Device boots normally (fresh start)
# NOTE: This is expected - erase prevents lost device recovery,
#       not post-factory-reset recovery

# 3. Restore from backup (if keys were backed up - should not be possible)
adb restore backup.ab
# Expected: Restore fails or data remains encrypted
```

## Phase 4: Performance & Reliability

### 4.1 Timing Tests
```
Measure time from button press to completion:

Test 1: Fully booted, screen on
- Button press to erase completion: < 10 seconds

Test 2: Screen off, device locked
- Button press to erase completion: < 15 seconds

Test 3: Heavy CPU load (app running)
- Button press to erase completion: < 20 seconds

All tests must complete before watchdog timeout (30s)
```

### 4.2 Reliability Tests
```
Repeat emergency erase trigger 50 times:
- Success rate must be 100%
- No partial erasures allowed
- Verification step must always pass

Test under adverse conditions:
- Low battery (5%): Should complete
- High temperature: Should complete
- During OTA update: Should abort OTA, then complete erase
- During phone call: Should terminate call, complete erase
```

## Phase 5: Compliance Verification

### 5.1 Cryptographic Verification
```python
# Verify key destruction meets standards

import subprocess
import time

def verify_key_destruction():
    """
    Verify that keys are cryptographically destroyed
    per NIST SP 800-88 Rev. 1 guidelines
    """
    
    # Trigger erase
    subprocess.run(["adb", "shell", "trigger_emergency_erase"])
    time.sleep(10)
    
    # Attempt to recover key material
    result = subprocess.run(
        ["adb", "shell", "dd if=/dev/block/by-name/metadata bs=1M"],
        capture_output=True
    )
    
    # Search for key patterns (should find none)
    key_patterns = [
        b"FBE_CE_KEY",
        b"FBE_DE_KEY", 
        b"SYNTHETIC_PASSWORD",
        # Add known key header patterns
    ]
    
    for pattern in key_patterns:
        if pattern in result.stdout:
            raise Exception(f"Key material found: {pattern}")
    
    print("✓ No key material found in metadata partition")
    
    # Verify hardware confirmation
    keystore_log = subprocess.run(
        ["adb", "logcat", "-d", "keystore2:*"],
        capture_output=True
    )
    
    if b"deleteKey succeeded" not in keystore_log.stdout:
        raise Exception("Hardware deletion not confirmed")
    
    print("✓ Hardware deletion confirmed")
    
    return True

if __name__ == "__main__":
    verify_key_destruction()
```

## Phase 6: Documentation Requirements

### Checklist:
- [ ] User manual includes emergency erase procedure
- [ ] Warning about permanent data loss
- [ ] False trigger prevention documented
- [ ] Recovery procedure (factory reset) documented
- [ ] Enterprise admin guide (how to enable/disable)
- [ ] Forensic analysis report (external audit)
- [ ] Compliance certification (FIPS 140-2 Level 3 if applicable)

## Known Limitations

1. **Physical access required**: Attacker with button combo knowledge could erase device
   - Mitigation: Require additional authentication (future enhancement)

2. **Power-off vulnerability**: If device powered off before erase completes
   - Mitigation: Fast execution (<10s) minimizes window

3. **Hardware failure**: If TEE/KeyMint unavailable during erase
   - Mitigation: Software still deletes key files; device marked dead

4. **Backup keys**: If FBE keys were backed up externally (should not be possible)
   - Mitigation: Keys should never be exportable per Android security model
