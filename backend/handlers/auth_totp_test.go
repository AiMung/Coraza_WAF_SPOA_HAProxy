package handlers

import (
	"strings"
	"testing"
	"time"
)

func TestTOTPGenerationAndValidation(t *testing.T) {
	// 1. Generate a valid Base32 TOTP Secret
	secret := GenerateTOTPSecret()
	if len(secret) < 16 {
		t.Fatalf("Expected secret length >= 16, got %d (%s)", len(secret), secret)
	}

	// 2. Compute 6-digit TOTP code for current time
	now := time.Now()
	code, err := ComputeTOTP(secret, now)
	if err != nil {
		t.Fatalf("Failed to compute TOTP: %v", err)
	}

	if len(code) != 6 {
		t.Fatalf("Expected 6-digit code, got %s (len: %d)", code, len(code))
	}

	// 3. Validate code against secret
	if !ValidateTOTP(secret, code) {
		t.Errorf("ValidateTOTP failed for freshly generated code %s with secret %s", code, secret)
	}

	// 4. Validate wrong code fails
	wrongCode := "000000"
	if code == "000000" {
		wrongCode = "999999"
	}
	if ValidateTOTP(secret, wrongCode) {
		t.Errorf("ValidateTOTP should fail for wrong code %s", wrongCode)
	}

	// 5. Generate URI for Google Authenticator
	uri := GenerateTOTPURI("admin", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/") {
		t.Errorf("Expected otpauth:// URI, got %s", uri)
	}
	if !strings.Contains(uri, secret) {
		t.Errorf("Expected URI to contain secret, got %s", uri)
	}
}

func TestTOTPAtDriftedReferenceTimeAndPendingToken(t *testing.T) {
	secret := GenerateTOTPSecret()
	realUTCTime := time.Now().Add(9300 * time.Second)
	code, err := ComputeTOTP(secret, realUTCTime)
	if err != nil {
		t.Fatalf("ComputeTOTP failed: %v", err)
	}

	if !ValidateTOTPAt(secret, code, realUTCTime) {
		t.Errorf("ValidateTOTPAt failed for matching drifted reference time")
	}
	if ValidateTOTPAt(secret, code, time.Now()) {
		t.Errorf("ValidateTOTPAt should not validate a 2.5h future code against local uncompensated clock")
	}

	tok := generatePending2FAToken("admin", "192.168.246.1")
	if !verifyPending2FAToken(tok, "admin", "192.168.246.1") {
		t.Errorf("Expected valid pending 2FA token to verify")
	}
	if verifyPending2FAToken(tok, "other", "192.168.246.1") {
		t.Errorf("Pending 2FA token must be bound to username")
	}
	if verifyPending2FAToken(tok, "admin", "10.0.0.1") {
		t.Errorf("Pending 2FA token must be bound to client IP")
	}
	if verifyPending2FAToken(tok+"tamper", "admin", "192.168.246.1") {
		t.Errorf("Tampered pending 2FA token must fail")
	}
}

func TestTurnstileTokenVerification(t *testing.T) {
	// Test simulation tokens
	if !VerifyTurnstileToken("cf_sim_test_token_123", "127.0.0.1") {
		t.Errorf("Expected simulated Turnstile token to pass")
	}

	if !VerifyTurnstileToken("1x00000000000000000000AA", "127.0.0.1") {
		t.Errorf("Expected Cloudflare official test key to pass")
	}

	// Empty token must fail
	if VerifyTurnstileToken("", "127.0.0.1") {
		t.Errorf("Expected empty token to fail")
	}
}
