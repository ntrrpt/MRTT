package main

import (
	"testing"
	"time"
)

func TestSyncGrantExpiryFollowsConfigLifetime(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	day := int64(24 * 60 * 60)
	grants := map[string]bindingGrant{
		"own":   {Provider: "vk", Account: "a", Peer: "p:1", PasswordID: "pw", ExpiresAt: now.Unix() + day},
		"other": {Provider: "vk", Account: "b", Peer: "p:1", PasswordID: "other", ExpiresAt: now.Unix() + day},
	}
	if !syncGrantExpiry(grants, "pw", now.Unix()+30*day, now) || grants["own"].ExpiresAt != now.Unix()+30*day {
		t.Fatalf("extended config kept grant expiry %d", grants["own"].ExpiresAt)
	}
	if grants["other"].ExpiresAt != now.Unix()+day {
		t.Fatal("another config's grant changed")
	}
	if !syncGrantExpiry(grants, "pw", 0, now) || grants["own"].ExpiresAt != now.Unix()+365*day {
		t.Fatalf("unlimited config: grant expiry %d, want the 365-day cap", grants["own"].ExpiresAt)
	}
	if syncGrantExpiry(grants, "pw", 0, now) {
		t.Fatal("unchanged expiry reported a change")
	}
}

func TestBindingRejectsMembersOfExpiredOrDisabledSubscription(t *testing.T) {
	previousDB := db
	t.Cleanup(func() { db = previousDB })
	past := time.Now().Add(-time.Hour).Unix()
	db = &Database{
		Passwords: map[string]*PasswordEntry{
			"source": {},
			"member": {SubscriptionID: "sub", SubscriptionSource: "source"},
		},
		Subscriptions: map[string]managedSubscription{"sub": {ID: "sub", Enabled: true}},
	}
	grant := bindingGrant{PasswordID: wrapKeyID("member")}
	if !grant.passwordActive() {
		t.Fatal("active subscription member rejected")
	}
	db.Subscriptions["sub"] = managedSubscription{ID: "sub", Enabled: true, ExpiresAt: &past}
	if grant.passwordActive() {
		t.Fatal("expired subscription still authorizes TURN")
	}
	db.Subscriptions["sub"] = managedSubscription{ID: "sub", Enabled: false}
	if grant.passwordActive() {
		t.Fatal("disabled subscription still authorizes TURN")
	}
	db.Subscriptions["sub"] = managedSubscription{ID: "sub", Enabled: true}
	db.Passwords["source"].IsDeactivated = true
	if grant.passwordActive() {
		t.Fatal("deactivated source config still authorizes TURN")
	}
}
