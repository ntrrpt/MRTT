package main

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
)

type managedSubscription struct {
	ID         string                 `json:"id"`
	Name       string                 `json:"name"`
	Enabled    bool                   `json:"enabled"`
	Accounts   map[string]string      `json:"accounts,omitempty"`
	Provider   string                 `json:"provider,omitempty"`
	GroupID    string                 `json:"group_id,omitempty"`
	MaxDevices int                    `json:"max_devices,omitempty"`
	ExpiresAt  *int64                 `json:"expires_at,omitempty"`
	Admission  *subscriptionAdmission `json:"admission,omitempty"`
	Nodes      []string               `json:"nodes,omitempty"`
	Admitted   []string               `json:"admitted_devices,omitempty"`
}

func subscriptionDeviceID(subscriptionID, wireDeviceID string) string {
	digest := sha256.Sum256([]byte("MRTT-SUB-DEVICE-v1\x00" + subscriptionID + "\x00" + wireDeviceID))
	return hex.EncodeToString(digest[:])
}

func subscriptionDevices(database *Database, subscriptionID string) map[string]struct{} {
	seen := make(map[string]struct{})
	for _, device := range database.Subscriptions[subscriptionID].Admitted {
		seen[device] = struct{}{}
	}
	for _, entry := range database.Passwords {
		if entry == nil || entry.SubscriptionID != subscriptionID {
			continue
		}
		for _, id := range entryDeviceIDs(entry) {
			key := ""
			if device := database.Devices[id]; device != nil {
				key = device.SubscriptionDeviceID
			}
			if key == "" {
				key = subscriptionDeviceID(subscriptionID, id)
			}
			seen[key] = struct{}{}
		}
	}
	return seen
}

// subscriptionSourceSlots returns subscribers in allocation order. Legacy
// members with no order get a stable position ahead of newly created members.
func subscriptionSourceSlots(source *PasswordEntry, password string) []*PasswordEntry {
	if source == nil || source.IsDeactivated || isPasswordExpired(source) {
		return nil
	}
	var slots []*PasswordEntry
	for _, entry := range db.Passwords {
		if entry != nil && entry.SubscriptionSource == password && !subscriptionExpiredLocked(entry) {
			slots = append(slots, entry)
		}
	}
	slices.SortFunc(slots, func(a, b *PasswordEntry) int {
		if a.SubscriptionAdded < b.SubscriptionAdded {
			return -1
		}
		if a.SubscriptionAdded > b.SubscriptionAdded {
			return 1
		}
		return strings.Compare(a.SubscriptionID, b.SubscriptionID)
	})
	if limit := source.deviceLimit(); limit > 0 {
		return slots[:min(len(slots), max(0, limit-len(entryDeviceIDs(source))))]
	}
	return slots
}

func effectiveExpiryLocked(entry *PasswordEntry) int64 {
	if entry.SubscriptionID == "" {
		return entry.ExpiresAt
	}
	source := db.Passwords[entry.SubscriptionSource]
	sub := db.Subscriptions[entry.SubscriptionID]
	var expiry int64
	if source != nil {
		expiry = source.ExpiresAt
	}
	if sub.ExpiresAt != nil && *sub.ExpiresAt > 0 && (expiry == 0 || *sub.ExpiresAt < expiry) {
		expiry = *sub.ExpiresAt
	}
	return expiry
}

func subscriptionExpiredLocked(entry *PasswordEntry) bool {
	expires := effectiveExpiryLocked(entry)
	return expires != 0 && time.Now().Unix() >= expires
}

func accessExpiredLocked(entry *PasswordEntry) bool {
	return entry == nil || subscriptionExpiredLocked(entry)
}

func accessDisabledLocked(entry *PasswordEntry) bool {
	if entry.IsDeactivated {
		return true
	}
	if entry.SubscriptionID == "" {
		return false
	}
	source := db.Passwords[entry.SubscriptionSource]
	return !db.Subscriptions[entry.SubscriptionID].Enabled || source == nil || source.IsDeactivated
}

func accessAllowsDeviceLocked(password string, entry *PasswordEntry, deviceID, wireDeviceID string) bool {
	if entry.SubscriptionID == "" {
		if passwordEntryHasDevice(entry, deviceID) || entry.deviceLimit() < 0 {
			return true
		}
		return len(entryDeviceIDs(entry))+len(subscriptionSourceSlots(entry, password)) < entry.deviceLimit()
	}
	source := db.Passwords[entry.SubscriptionSource]
	if !slices.Contains(subscriptionSourceSlots(source, entry.SubscriptionSource), entry) {
		return false
	}
	return subscriptionAllowsDeviceLocked(entry, deviceID, wireDeviceID)
}

func subscriptionAllowsDeviceLocked(entry *PasswordEntry, deviceID, wireDeviceID string) bool {
	sub := db.Subscriptions[entry.SubscriptionID]
	if sub.MaxDevices <= 0 || passwordEntryHasDevice(entry, deviceID) {
		return true
	}
	devices := subscriptionDevices(db, sub.ID)
	_, bound := devices[subscriptionDeviceID(sub.ID, wireDeviceID)]
	return bound || len(devices) < sub.MaxDevices
}

type managedSubscriptionMember struct {
	adminPasswordView
	Source string `json:"source"`
}

type managedSubscriptionView struct {
	managedSubscription
	Members []managedSubscriptionMember `json:"members"`
	Devices []string                    `json:"devices"`
}

func subscriptionViewsLocked() []managedSubscriptionView {
	views := make([]managedSubscriptionView, 0, len(db.Subscriptions))
	for _, sub := range db.Subscriptions {
		view := managedSubscriptionView{managedSubscription: sub, Members: []managedSubscriptionMember{}}
		for pass, entry := range db.Passwords {
			if entry != nil && entry.SubscriptionID == sub.ID {
				view.Members = append(view.Members, managedSubscriptionMember{toAdminPasswordView(pass, entry), entry.SubscriptionSource})
			}
		}
		view.Devices = slices.Sorted(maps.Keys(subscriptionDevices(db, sub.ID)))
		if view.Devices == nil {
			view.Devices = []string{}
		}
		views = append(views, view)
	}
	return views
}

func handleAdminSubscriptions(w http.ResponseWriter, r *http.Request) {
	var in struct {
		managedSubscription
		Op           string   `json:"op"`
		Sources      []string `json:"sources"`
		DeviceLimit  *int     `json:"max_devices"`
		Days         *int     `json:"days"`
		SharedExpiry *int64   `json:"shared_expiry"`
	}
	if !adminJSON(w, r, &in) {
		return
	}
	dbMutex.Lock()
	defer dbMutex.Unlock()
	if r.Method == http.MethodGet {
		writeAdminJSON(w, http.StatusOK, map[string]any{"subscriptions": subscriptionViewsLocked()})
		return
	}
	in.ID = strings.TrimSpace(in.ID)
	current, exists := db.Subscriptions[in.ID]
	if in.ID == "" || len(in.ID) > 64 || (!exists && in.Op != "save") {
		writeAdminError(w, http.StatusBadRequest, "invalid subscription ID")
		return
	}

	next := *db
	next.Subscriptions = make(map[string]managedSubscription, len(db.Subscriptions)+1)
	maps.Copy(next.Subscriptions, db.Subscriptions)
	next.Passwords = maps.Clone(db.Passwords)
	next.Devices = maps.Clone(db.Devices)
	next.profileKeys = nil
	existing := make(map[string]string)
	for pass, entry := range db.Passwords {
		if entry != nil && entry.SubscriptionID == in.ID {
			existing[entry.SubscriptionSource] = pass
		}
	}

	switch in.Op {
	case "save":
		if !in.Admission.valid() {
			writeAdminError(w, http.StatusBadRequest, "invalid subscription admission settings")
			return
		}
		if in.Admission == nil {
			in.Admission = current.Admission
		}
		in.Admitted = current.Admitted
		if in.Nodes == nil {
			in.Nodes = current.Nodes
		}
		if !validName(in.Name) ||
			len(in.Sources) == 0 && (in.Admission == nil || in.Admission.Endpoint != "") {
			writeAdminError(w, http.StatusBadRequest, "invalid subscription name or members")
			return
		}
		if in.Provider != "vk" && in.Provider != "max" {
			writeAdminError(w, http.StatusBadRequest, "invalid transport provider")
			return
		}
		if in.GroupID != "" && groupIndexLocked(in.GroupID) < 0 {
			writeAdminError(w, http.StatusBadRequest, "routing group not found")
			return
		}
		in.Enabled = exists && current.Enabled
		in.MaxDevices, in.ExpiresAt = current.MaxDevices, current.ExpiresAt
		if in.DeviceLimit != nil {
			if *in.DeviceLimit < 0 || *in.DeviceLimit > 10000 {
				writeAdminError(w, http.StatusBadRequest, "invalid subscription device limit")
				return
			}
			in.MaxDevices = *in.DeviceLimit
		}
		if in.Days != nil {
			if *in.Days < 0 || *in.Days > 365 {
				writeAdminError(w, http.StatusBadRequest, "subscription days must be between 0 and 365")
				return
			}
			expires := expiryAfterDays(*in.Days)
			in.ExpiresAt = &expires
		}
		if in.SharedExpiry != nil {
			if *in.SharedExpiry < 0 || in.Admission == nil || in.Admission.Endpoint == "" {
				writeAdminError(w, http.StatusBadRequest, "invalid shared subscription expiry")
				return
			}
			in.ExpiresAt = in.SharedExpiry
		}
		next.Subscriptions[in.ID] = in.managedSubscription
		seen := make(map[string]bool)
		for _, source := range in.Sources {
			entry := db.Passwords[source]
			if entry == nil || entry.SubscriptionID != "" || isPasswordExpired(entry) || entry.IsDeactivated {
				writeAdminError(w, http.StatusBadRequest, "source profile is unavailable")
				return
			}
			if seen[source] {
				continue
			}
			seen[source] = true
			pass := existing[source]
			if pass == "" {
				var err error
				pass, err = generatePassword()
				if err != nil || pass == db.MainPassword || next.Passwords[pass] != nil {
					writeAdminError(w, http.StatusInternalServerError, "failed to generate subscription password")
					return
				}
			}
			updated := *entry
			updated.SubscriptionID, updated.SubscriptionSource = in.ID, source
			updated.IsDeactivated = !in.Enabled
			updated.MaxDevices, updated.ExpiresAt = -1, 0
			updated.SubscriptionAdded = time.Now().UnixNano()
			if in.GroupID != "" {
				updated.GroupID, updated.AppRouting = in.GroupID, nil
			}
			updated.DeviceID, updated.DeviceIDs, updated.DownBytes, updated.UpBytes = "", nil, 0, 0
			if previous := db.Passwords[pass]; previous != nil {
				updated.SubscriptionAdded = previous.SubscriptionAdded
				updated.DeviceID, updated.DeviceIDs = previous.DeviceID, previous.DeviceIDs
				updated.DownBytes, updated.UpBytes = previous.DownBytes, previous.UpBytes
			}
			next.Passwords[pass] = &updated
			delete(existing, source)
		}
	case "defaults":
		if in.Provider != "vk" && in.Provider != "max" {
			writeAdminError(w, http.StatusBadRequest, "invalid transport provider")
			return
		}
		current.Accounts, current.Provider = in.Accounts, in.Provider
		next.Subscriptions[in.ID] = current
		clear(existing)
	case "admission":
		if in.Admission == nil || !in.Admission.valid() || len(in.Admitted) > 25000 {
			writeAdminError(w, http.StatusBadRequest, "invalid subscription admission settings")
			return
		}
		current.Admission = in.Admission
		current.Nodes = in.Nodes
		if in.Admission.Endpoint == "" {
			devices := subscriptionDevices(db, current.ID)
			for _, id := range in.Admitted {
				hash, err := hex.DecodeString(id)
				if err != nil || len(hash) != 32 {
					writeAdminError(w, http.StatusBadRequest, "invalid subscription device")
					return
				}
				devices[id] = struct{}{}
			}
			current.Admitted = slices.Sorted(maps.Keys(devices))
		} else {
			current.Admitted = nil
		}
		next.Subscriptions[in.ID] = current
		clear(existing)
	case "enable":
		current.Enabled = in.Enabled
		next.Subscriptions[in.ID] = current
		for source, pass := range existing {
			entry := *db.Passwords[pass]
			entry.IsDeactivated = !in.Enabled
			next.Passwords[pass] = &entry
			delete(existing, source)
		}
	case "delete":
		delete(next.Subscriptions, in.ID)
	default:
		writeAdminError(w, http.StatusBadRequest, "invalid subscription operation")
		return
	}

	for _, pass := range existing {
		for _, id := range entryDeviceIDs(db.Passwords[pass]) {
			if owner, valid := deviceOwnerIDLocked(id); valid && owner == wrapKeyID(pass) {
				delete(next.Devices, id)
			}
		}
		delete(next.Passwords, pass)
	}
	if in.Op == "save" && in.MaxDevices > 0 && len(subscriptionDevices(&next, in.ID)) > in.MaxDevices {
		writeAdminError(w, http.StatusConflict, "the subscription already has more bound devices than the requested limit")
		return
	}

	added := make([]string, 0)
	for pass, entry := range next.Passwords {
		if entry == nil || entry.SubscriptionID != in.ID || entry.IsDeactivated {
			continue
		}
		old := db.Passwords[pass]
		if old != nil && !old.IsDeactivated {
			continue
		}
		if err := serverWrapKeys.AddPassword(pass); err != nil {
			for _, key := range added {
				serverWrapKeys.RemovePassword(key)
			}
			writeAdminError(w, http.StatusInternalServerError, "failed to activate subscription")
			return
		}
		added = append(added, pass)
	}
	previous := db
	if !saveManageChangeLocked(w, &next) {
		for _, pass := range added {
			serverWrapKeys.RemovePassword(pass)
		}
		return
	}
	for pass, entry := range previous.Passwords {
		if entry == nil || entry.SubscriptionID != in.ID {
			continue
		}
		if updated := db.Passwords[pass]; updated == nil || updated.IsDeactivated {
			disconnectCredentialConnections(pass)
			serverWrapKeys.RemovePassword(pass)
		}
	}
	writeAdminJSON(w, http.StatusOK, map[string]any{"subscriptions": subscriptionViewsLocked()})
}
