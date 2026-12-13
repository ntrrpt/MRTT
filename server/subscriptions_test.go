package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestManagedSubscriptionRevokesOnlyItsCredentials(t *testing.T) {
	oldDB, oldFile, oldKeys := db, dbFile, serverWrapKeys
	t.Cleanup(func() {
		db, dbFile, serverWrapKeys = oldDB, oldFile, oldKeys
		setAdminAPIToken("")
	})
	dbFile = filepath.Join(t.TempDir(), "passwords.json")
	db = &Database{
		Passwords: map[string]*PasswordEntry{"standalone": {
			ExpiresAt:  time.Now().Add(time.Hour).Unix(),
			Label:      "Device",
			MaxDevices: 3,
		}},
		Devices: make(map[string]*ClientDevice),
	}
	serverWrapKeys = newWrapKeyStore()
	setAdminAPIToken("manage-token")
	mux := http.NewServeMux()
	registerAdminAPIRoutes(mux)

	const path = "/admin/subscriptions"
	save := map[string]any{
		"id": "sub", "op": "save", "name": "Family", "provider": "max", "sources": []string{"standalone"},
	}
	adminCall(t, mux, path, save)
	var issued string
	for pass, entry := range db.Passwords {
		if entry.SubscriptionID == "sub" {
			issued = pass
		}
	}
	if issued == "" || issued == "standalone" || !db.Passwords[issued].IsDeactivated {
		t.Fatal("subscription did not receive independent credentials pending setup")
	}
	adminCall(t, mux, path, map[string]any{"id": "sub", "op": "enable", "enabled": true})
	adminCall(t, mux, path, save)
	if len(db.Passwords) != 2 || db.Passwords[issued] == nil {
		t.Fatal("saving again replaced the existing link")
	}

	adminCall(t, mux, path, map[string]any{"id": "sub", "op": "enable", "enabled": false})
	if !db.Passwords[issued].IsDeactivated || db.Passwords["standalone"].IsDeactivated {
		t.Fatal("disable did not isolate the subscription")
	}
	if _, _, result := authorizeRawLocked("fresh-device", issued, true); result != "DENIED:deactivated" {
		t.Fatalf("disabled subscription was accepted: %q", result)
	}
	adminCall(t, mux, path, map[string]any{"id": "sub", "op": "enable", "enabled": true})
	if db.Passwords[issued].IsDeactivated {
		t.Fatal("subscription could not be re-enabled")
	}
	adminCall(t, mux, path, map[string]any{"id": "sub", "op": "delete"})
	if db.Passwords[issued] != nil || db.Passwords["standalone"] == nil {
		t.Fatal("delete did not revoke only the subscription credentials")
	}
}

func TestSubscriptionSharesDeviceLimitAndExpiryAcrossMembers(t *testing.T) {
	oldDB, oldFile, oldKeys := db, dbFile, serverWrapKeys
	t.Cleanup(func() {
		db, dbFile, serverWrapKeys = oldDB, oldFile, oldKeys
		setAdminAPIToken("")
	})
	dbFile = filepath.Join(t.TempDir(), "passwords.json")
	db = &Database{
		Passwords: map[string]*PasswordEntry{"source-a": {MaxDevices: 1}, "source-b": {MaxDevices: 3}},
		Devices:   make(map[string]*ClientDevice),
	}
	serverWrapKeys = newWrapKeyStore()
	setAdminAPIToken("manage-token")
	mux := http.NewServeMux()
	registerAdminAPIRoutes(mux)
	const path = "/admin/subscriptions"
	adminCall(t, mux, path, map[string]any{
		"id": "sub", "op": "save", "name": "Family", "provider": "max",
		"sources": []string{"source-a", "source-b"}, "max_devices": 1, "days": 1,
	})
	adminCall(t, mux, path, map[string]any{"id": "sub", "op": "enable", "enabled": true})
	var aliases []string
	expiry := db.Subscriptions["sub"].ExpiresAt
	if expiry == nil || *expiry <= time.Now().Unix() {
		t.Fatal("subscription does not have a future expiry")
	}
	for pass, entry := range db.Passwords {
		if entry.SubscriptionID == "sub" {
			aliases = append(aliases, pass)
			if entry.ExpiresAt != 0 || effectiveExpiryLocked(entry) != *expiry {
				t.Fatal("subscription expiry was not enforced independently")
			}
		}
	}
	if len(aliases) != 2 {
		t.Fatalf("want two issued members, got %d", len(aliases))
	}
	if _, _, denial := authorizeRawLocked("phone-a", aliases[0], true); denial != "" {
		t.Fatalf("first member denied first device: %s", denial)
	}
	if _, _, denial := authorizeRawLocked("phone-b", aliases[1], true); denial != "DENIED:device_limit" {
		t.Fatalf("second member bypassed the subscription limit: %q", denial)
	}
	if _, _, denial := authorizeRawLocked("phone-a", aliases[1], true); denial != "" {
		t.Fatalf("same device denied a second member: %s", denial)
	}
	if _, _, denial := authorizeRawLocked("phone-b", "source-a", true); denial != "DENIED:device_limit" {
		t.Fatalf("the subscription did not reserve the only profile device slot: %q", denial)
	}
	if slots := toAdminPasswordView("source-a", db.Passwords["source-a"]).SubscriptionSlots; len(slots) != 1 || slots[0] != "Family" {
		t.Fatalf("expected the subscription to be listed as a profile device: %v", slots)
	}
	adminCall(t, mux, path, map[string]any{
		"id": "sub", "op": "save", "name": "Family", "provider": "max",
		"sources": []string{"source-a", "source-b"}, "max_devices": 0, "days": 0,
	})
	for _, alias := range aliases {
		if _, _, denial := authorizeRawLocked("phone-b", alias, true); denial != "" {
			t.Fatalf("an unlimited subscription exhausted its profile's existing reservation: %q", denial)
		}
	}
	now := time.Now().Unix()
	for _, alias := range aliases {
		source := db.Passwords[db.Passwords[alias].SubscriptionSource]
		source.ExpiresAt = now - 1
		if _, _, denial := authorizeRawLocked("phone-a", alias, true); denial != "DENIED:expired" {
			t.Fatalf("an unlimited subscription extended an expired source: %q", denial)
		}
		source.ExpiresAt = 0
	}
	db.Passwords["source-a"].DeviceID = "standalone-phone"
	for _, alias := range aliases {
		if db.Passwords[alias].SubscriptionSource != "source-a" {
			continue
		}
		if _, _, denial := authorizeRawLocked("phone-a", alias, true); denial != "DENIED:device_limit" {
			t.Fatalf("an already full profile accepted a subscription device: %q", denial)
		}
	}
}

func TestSharedSubscriptionAdmissionReservesOneDeviceAcrossNodes(t *testing.T) {
	oldDB, oldFile := db, dbFile
	t.Cleanup(func() { db, dbFile = oldDB, oldFile })
	dbFile = filepath.Join(t.TempDir(), "passwords.json")
	token := strings.Repeat("a", 64)
	db = &Database{
		Subscriptions: map[string]managedSubscription{
			"shared": {ID: "shared", Enabled: true, MaxDevices: 1, Admission: &subscriptionAdmission{Token: token}},
		},
	}
	admit := func(label string, secret string) int {
		t.Helper()
		digest := subscriptionDeviceID("shared", label)
		request := httptest.NewRequest(http.MethodPost, "/admin/subscriptions/admit",
			strings.NewReader(`{"id":"shared","device":"`+digest+`"}`))
		request.Header.Set("Authorization", "Bearer "+secret)
		reply := httptest.NewRecorder()
		admitSubscriptionDevice(reply, request)
		return reply.Code
	}
	if got := admit("phone", "wrong-token"); got != http.StatusForbidden {
		t.Fatalf("wrong bearer: HTTP %d", got)
	}
	if got := admit("phone", token); got != http.StatusNoContent {
		t.Fatalf("first node refused the device: HTTP %d", got)
	}
	if got := admit("phone", token); got != http.StatusNoContent {
		t.Fatalf("another node refused the same device: HTTP %d", got)
	}
	if got := admit("other-phone", token); got != http.StatusConflict {
		t.Fatalf("a second device bypassed the global limit: HTTP %d", got)
	}
	if len(subscriptionDevices(db, "shared")) != 1 {
		t.Fatal("expected one persisted subscriber device")
	}
}

func TestIndependentPasswordsAndSubscriptionBeyondLegacyCaps(t *testing.T) {
	oldDB, oldFile, oldKeys := db, dbFile, serverWrapKeys
	t.Cleanup(func() { db, dbFile, serverWrapKeys = oldDB, oldFile, oldKeys; setAdminAPIToken("") })
	dbFile = filepath.Join(t.TempDir(), "passwords.json")
	db = &Database{Passwords: map[string]*PasswordEntry{}, Devices: map[string]*ClientDevice{}}
	serverWrapKeys = newWrapKeyStore()
	setAdminAPIToken("manage-token")
	mux := http.NewServeMux()
	registerAdminAPIRoutes(mux)
	for i := 0; i < 12; i++ {
		req := httptest.NewRequest("POST", "/admin/passwords", strings.NewReader("days=0&max_devices=2"))
		req.Header.Set("Authorization", "Bearer manage-token")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != 200 || len(db.Passwords) != i+1 {
			t.Fatalf("create %d returned %d", i+1, w.Code)
		}
	}
	var sources []string
	for pass := range db.Passwords {
		sources = append(sources, pass)
	}
	for i := 0; i < 200; i++ {
		db.Passwords["existing"+strconv.Itoa(i)] = &PasswordEntry{Label: "Existing"}
	}
	save := map[string]any{"id": "many", "op": "save", "name": "Many", "sources": sources, "provider": "vk"}
	adminCall(t, mux, "/admin/subscriptions", save)
	adminCall(t, mux, "/admin/subscriptions", save)
	if len(db.Passwords) != 224 {
		t.Fatalf("expected 224 passwords, got %d", len(db.Passwords))
	}
	for _, pass := range sources {
		if db.Passwords[pass] == nil || db.Passwords[pass].MaxDevices != 2 {
			t.Fatal("original profile changed")
		}
	}
}
