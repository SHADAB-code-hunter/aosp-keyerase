#!/system/bin/sh
# Test script: test_emergency_erase.sh

echo "=== Emergency Erase Integration Test ==="

# 1. Setup test environment
echo "Creating test user..."
pm create-user --profileOf 0 TestUser
TEST_USER_ID=$?

# 2. Populate with test data
echo "Creating encrypted test data..."
su ${TEST_USER_ID} -c "echo 'sensitive data' > /data/user/${TEST_USER_ID}/test.txt"

# 3. Create keystore keys
echo "Generating keystore keys..."
keystore_cli generate test_key_rsa RSA 2048

# 4. Verify data is accessible
echo "Verifying data accessibility..."
su ${TEST_USER_ID} -c "cat /data/user/${TEST_USER_ID}/test.txt" || exit 1

# 5. Trigger emergency erase via adb (not button combo)
echo "Triggering emergency erase..."
setprop persist.security.emergency_erase active
am broadcast -a android.security.keyerase.TRIGGER_ERASE

# Wait for completion
sleep 5

# 6. Verify keys destroyed
echo "Verifying key destruction..."

# Check FBE keys
vdc cryptfs get_user_key_state ${TEST_USER_ID}
# Should return "locked" or error

# Check keystore
keystore_cli list | grep test_key_rsa
# Should return nothing

# Check data inaccessibility
su ${TEST_USER_ID} -c "cat /data/user/${TEST_USER_ID}/test.txt" 2>&1 | grep -q "Permission denied"
if [ $? -eq 0 ]; then
    echo "SUCCESS: Data is inaccessible"
else
    echo "FAILURE: Data is still accessible"
    exit 1
fi

# 7. Verify reboot triggers halt
echo "Verifying dead state persistence..."
getprop persist.security.keyerase | grep -q "complete"
if [ $? -eq 0 ]; then
    echo "SUCCESS: Dead state persisted"
else
    echo "FAILURE: Dead state not persisted"
    exit 1
fi

echo "=== All tests passed ==="
