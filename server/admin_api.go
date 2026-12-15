package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var adminTokenHash [32]byte
var adminTokenReady bool
var adminTokenMu sync.RWMutex

type adminAuthAttempt struct {
	count       int
	windowStart time.Time
	blockedTill time.Time
}

var adminAuthMu sync.Mutex
var adminAuthAttempts = map[string]adminAuthAttempt{}

func setAdminAPIToken(token string) {
	adminTokenMu.Lock()
	adminTokenHash = sha256.Sum256([]byte(token))
	adminTokenReady = token != ""
	adminTokenMu.Unlock()
}

func adminAuthorized(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	now := time.Now()
	adminAuthMu.Lock()
	attempt := adminAuthAttempts[host]
	if now.Before(attempt.blockedTill) {
		adminAuthMu.Unlock()
		return false
	}
	adminAuthMu.Unlock()

	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		recordAdminAuthFailure(host, now)
		return false
	}
	tokenHash := sha256.Sum256([]byte(strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))))
	adminTokenMu.RLock()
	ready := adminTokenReady
	expected := adminTokenHash
	adminTokenMu.RUnlock()
	if !ready || subtle.ConstantTimeCompare(tokenHash[:], expected[:]) != 1 {
		recordAdminAuthFailure(host, now)
		return false
	}
	adminAuthMu.Lock()
	delete(adminAuthAttempts, host)
	adminAuthMu.Unlock()
	return true
}

func recordAdminAuthFailure(host string, now time.Time) {
	adminAuthMu.Lock()
	for address, existing := range adminAuthAttempts {
		if now.Sub(existing.windowStart) > 10*time.Minute && now.After(existing.blockedTill) {
			delete(adminAuthAttempts, address)
		}
	}
	attempt := adminAuthAttempts[host]
	if attempt.windowStart.IsZero() || now.Sub(attempt.windowStart) > time.Minute {
		attempt = adminAuthAttempt{windowStart: now}
	}
	attempt.count++
	if attempt.count >= 5 {
		attempt.blockedTill = now.Add(5 * time.Minute)
	}
	adminAuthAttempts[host] = attempt
	adminAuthMu.Unlock()
}

func writeAdminJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeAdminError(w http.ResponseWriter, status int, msg string) {
	writeAdminJSON(w, status, map[string]string{"error": msg})
}

func setAdminCORSHeaders(w http.ResponseWriter, methods string) {
	w.Header().Set("Access-Control-Allow-Methods", methods+", OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
	w.Header().Set("Cache-Control", "no-store")
}

type adminPasswordView struct {
	Password          string   `json:"password"`
	Label             string   `json:"label"`
	VkHash            string   `json:"vk_hash"`
	Ports             string   `json:"ports"`
	MaxDevices        int      `json:"max_devices"`
	DeviceIDs         []string `json:"device_ids"`
	ExpiresAt         int64    `json:"expires_at"`
	IsDeactivated     bool     `json:"is_deactivated"`
	DownBytes         int64    `json:"down_bytes"`
	UpBytes           int64    `json:"up_bytes"`
	ActiveDevices     int      `json:"active_devices"`
	SubscriptionSlots []string `json:"subscription_slots,omitempty"`
	GroupID           string   `json:"group_id,omitempty"`
	// Старые версии приложения эти поля игнорируют.
	DiagKey    string `json:"diag_key,omitempty"`
	RawPort    int    `json:"raw_port,omitempty"`
	DirectPort int    `json:"direct_port,omitempty"`
}

func toAdminPasswordView(pass string, entry *PasswordEntry) adminPasswordView {
	deviceIDs := entry.DeviceIDs
	if len(deviceIDs) == 0 && entry.DeviceID != "" {
		deviceIDs = []string{entry.DeviceID}
	}
	maxDevs := entry.deviceLimit()
	var slots []string
	if entry.SubscriptionID != "" {
		maxDevs = db.Subscriptions[entry.SubscriptionID].MaxDevices
	} else {
		for _, member := range subscriptionSourceSlots(entry, pass) {
			slots = append(slots, db.Subscriptions[member.SubscriptionID].Name)
		}
	}

	activeDevicesMu.Lock()
	active := 0
	for _, id := range deviceIDs {
		if activeDevices[id] > 0 {
			active++
		}
	}
	activeDevicesMu.Unlock()

	return adminPasswordView{
		Password:          pass,
		Label:             entry.Label,
		VkHash:            entry.VkHash,
		Ports:             entry.Ports,
		MaxDevices:        maxDevs,
		DeviceIDs:         deviceIDs,
		ExpiresAt:         effectiveExpiryLocked(entry),
		SubscriptionSlots: slots,
		IsDeactivated:     entry.IsDeactivated,
		DownBytes:         entry.DownBytes,
		UpBytes:           entry.UpBytes,
		ActiveDevices:     active,
		GroupID:           entry.GroupID,
		DiagKey:           serverDiag.Token(),
		RawPort:           serverDiag.Port("raw"),
		DirectPort:        serverDiag.Port("direct"),
	}
}

// GET /admin/passwords — список всех сгенерированных паролей
func handleAdminListPasswords(w http.ResponseWriter, r *http.Request) {
	setAdminCORSHeaders(w, "GET")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}
	if !adminAuthorized(r) {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	dbMutex.Lock()
	if cleanupExpiredPasswordsLocked() > 0 {
		saveDB()
	}
	views := make([]adminPasswordView, 0, len(db.Passwords))
	for pass, entry := range db.Passwords {
		if entry == nil || entry.SubscriptionID != "" {
			continue
		}
		views = append(views, toAdminPasswordView(pass, entry))
	}
	dbMutex.Unlock()

	writeAdminJSON(w, http.StatusOK, map[string]interface{}{"passwords": views})
}

// POST /admin/passwords — создать новый пароль
// Form: vk_hash (legacy optional), days (default 30), max_devices (default -1, unlimited),
// ports (optional), label (optional — имя человека/заметка, если пусто — авто "Доступ N")
func handleAdminCreatePassword(w http.ResponseWriter, r *http.Request) {
	setAdminCORSHeaders(w, "POST")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}
	if !adminAuthorized(r) {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	vkHash := r.FormValue("vk_hash")
	days := 30
	if v := r.FormValue("days"); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed < 0 || parsed > 365 {
			writeAdminError(w, http.StatusBadRequest, "days must be between 0 and 365")
			return
		}
		days = parsed
	}
	maxDevices := -1
	if v := r.FormValue("max_devices"); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil || (parsed != -1 && parsed < 1) {
			writeAdminError(w, http.StatusBadRequest, "max_devices must be positive or -1 for unlimited")
			return
		}
		maxDevices = parsed
	}
	ports := r.FormValue("ports")
	label := r.FormValue("label")

	dbMutex.Lock()
	if cleanupExpiredPasswordsLocked() > 0 {
		saveDB()
	}
	newPass := ""
	for i := 0; i < 10; i++ {
		candidate, generateErr := generatePassword()
		if generateErr != nil {
			break
		}
		if _, exists := db.Passwords[candidate]; !exists && candidate != db.MainPassword {
			newPass = candidate
			break
		}
	}
	if newPass == "" {
		dbMutex.Unlock()
		writeAdminError(w, http.StatusInternalServerError, "failed to generate a unique password")
		return
	}
	if err := serverWrapKeys.AddPassword(newPass); err != nil {
		dbMutex.Unlock()
		writeAdminError(w, http.StatusInternalServerError, "failed to create WRAP key")
		return
	}

	if label == "" {
		label = nextPasswordLabel()
	}
	entry := &PasswordEntry{
		Label:      label,
		ExpiresAt:  expiryAfterDays(days),
		MaxDevices: maxDevices,
		VkHash:     vkHash,
		Ports:      ports,
	}
	if err := persistPasswordChangeLocked(newPass, entry, nil); err != nil {
		serverWrapKeys.RemovePassword(newPass)
		dbMutex.Unlock()
		writeAdminError(w, http.StatusInternalServerError, "failed to save access database")
		return
	}
	view := toAdminPasswordView(newPass, entry)
	dbMutex.Unlock()

	writeAdminJSON(w, http.StatusOK, view)
}

// POST /admin/passwords/update — редактирование уже существующего пароля.
// Form: password (required), label/vk_hash/max_devices/days — любые из них,
// только присланные поля меняются, остальные остаются как были. days, если
// передан, пересчитывает expires_at от текущего момента (как /new в боте).
var passwordUpdateMu sync.Mutex

var errPasswordGone = errors.New("password not found")

// applyPasswordForm returns entry with the form's fields applied, or a
// non-zero HTTP status and message for an invalid field.
func applyPasswordForm(updated PasswordEntry, form url.Values) (PasswordEntry, int, string) {
	if form.Has("label") {
		updated.Label = form.Get("label")
	}
	if form.Has("vk_hash") {
		updated.VkHash = form.Get("vk_hash")
	}
	if form.Has("max_devices") {
		parsed, err := strconv.Atoi(form.Get("max_devices"))
		if err != nil || (parsed != -1 && parsed < 1) {
			return updated, http.StatusBadRequest, "max_devices must be positive or -1 for unlimited"
		}
		updated.MaxDevices = parsed
	}
	if form.Has("days") {
		parsed, err := strconv.Atoi(form.Get("days"))
		if err != nil || parsed < 0 || parsed > 365 {
			return updated, http.StatusBadRequest, "days must be between 0 and 365"
		}
		updated.ExpiresAt = expiryAfterDays(parsed)
	}
	return updated, 0, ""
}

func handleAdminUpdatePassword(w http.ResponseWriter, r *http.Request) {
	setAdminCORSHeaders(w, "POST")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}
	if !adminAuthorized(r) {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if err := r.ParseForm(); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid form data")
		return
	}

	pass := r.FormValue("password")
	if pass == "" {
		writeAdminError(w, http.StatusBadRequest, "password is required")
		return
	}

	// Admin updates run one at a time: the grant registry and the database are
	// two files, and their order must match between concurrent updates.
	passwordUpdateMu.Lock()
	defer passwordUpdateMu.Unlock()

	dbMutex.Lock()
	entry, exists := db.Passwords[pass]
	if !exists || entry == nil {
		dbMutex.Unlock()
		writeAdminError(w, http.StatusNotFound, "password not found")
		return
	}
	previousExpiry := entry.ExpiresAt
	updated, status, message := applyPasswordForm(*entry, r.Form)
	dbMutex.Unlock()
	if status != 0 {
		writeAdminError(w, status, message)
		return
	}

	syncGrants := r.Form.Has("days")
	expiresAt := updated.ExpiresAt
	if syncGrants {
		// Grants first, outside dbMutex: waiting for the registry lock must not
		// hold up TURN checks and routing of every other client. A busy registry
		// fails the request instead of confirming a term the binding lacks.
		if err := syncBindingExpiry(turnBindingsPath, wrapKeyID(pass), updated.ExpiresAt, time.Now()); err != nil {
			log.Printf("[TURN] Срок привязки конфига не обновлён: %v", err)
			writeAdminError(w, http.StatusServiceUnavailable, "binding registry is busy, try again")
			return
		}
	}

	dbMutex.Lock()
	entry, exists = db.Passwords[pass]
	var err error
	if !exists || entry == nil {
		err = errPasswordGone
	} else {
		// Re-apply to the current record: another writer (bot, subscriptions)
		// may have changed it while the registry was updated.
		updated, _, _ = applyPasswordForm(*entry, r.Form)
		updated.ExpiresAt = expiresAt // the exact term the grants received
		if !syncGrants {
			updated.ExpiresAt = entry.ExpiresAt
		}
		err = persistPasswordChangeLocked(pass, &updated, nil)
	}
	var view adminPasswordView
	if err == nil {
		view = toAdminPasswordView(pass, &updated)
	}
	dbMutex.Unlock()
	if err != nil {
		if syncGrants {
			// The database keeps the old term: give it back to the grants, or a
			// shortened grant would cut TURN off while the config shows active.
			if rollbackErr := syncBindingExpiry(turnBindingsPath, wrapKeyID(pass), previousExpiry, time.Now()); rollbackErr != nil {
				log.Printf("[TURN] Срок привязки не возвращён после ошибки записи базы: %v", rollbackErr)
			}
		}
		if errors.Is(err, errPasswordGone) {
			writeAdminError(w, http.StatusNotFound, "password not found")
		} else {
			writeAdminError(w, http.StatusInternalServerError, "failed to save access database")
		}
		return
	}

	writeAdminJSON(w, http.StatusOK, view)
}

// POST /admin/passwords/deactivate — Form: password
func handleAdminDeactivatePassword(w http.ResponseWriter, r *http.Request) {
	setAdminCORSHeaders(w, "POST")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}
	if !adminAuthorized(r) {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	pass := r.FormValue("password")
	if pass == "" {
		writeAdminError(w, http.StatusBadRequest, "password is required")
		return
	}

	dbMutex.Lock()
	entry, exists := db.Passwords[pass]
	if !exists || entry == nil {
		dbMutex.Unlock()
		writeAdminError(w, http.StatusNotFound, "password not found")
		return
	}
	updated := *entry
	updated.IsDeactivated = true
	if err := persistPasswordChangeLocked(pass, &updated, nil); err != nil {
		dbMutex.Unlock()
		writeAdminError(w, http.StatusInternalServerError, "failed to save access database")
		return
	}
	disconnectCredentialConnections(pass)
	serverWrapKeys.RemovePassword(pass)
	view := toAdminPasswordView(pass, &updated)
	dbMutex.Unlock()

	writeAdminJSON(w, http.StatusOK, view)
}

// POST /admin/passwords/activate — Form: password
func handleAdminActivatePassword(w http.ResponseWriter, r *http.Request) {
	setAdminCORSHeaders(w, "POST")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}
	if !adminAuthorized(r) {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	pass := r.FormValue("password")
	if pass == "" {
		writeAdminError(w, http.StatusBadRequest, "password is required")
		return
	}

	dbMutex.Lock()
	entry, exists := db.Passwords[pass]
	if !exists || entry == nil {
		dbMutex.Unlock()
		writeAdminError(w, http.StatusNotFound, "password not found")
		return
	}
	if err := serverWrapKeys.AddPassword(pass); err != nil {
		dbMutex.Unlock()
		writeAdminError(w, http.StatusInternalServerError, "failed to activate password")
		return
	}
	updated := *entry
	updated.IsDeactivated = false
	if err := persistPasswordChangeLocked(pass, &updated, nil); err != nil {
		if entry.IsDeactivated {
			serverWrapKeys.RemovePassword(pass)
		}
		dbMutex.Unlock()
		writeAdminError(w, http.StatusInternalServerError, "failed to save access database")
		return
	}
	view := toAdminPasswordView(pass, &updated)
	dbMutex.Unlock()

	writeAdminJSON(w, http.StatusOK, view)
}

// POST /admin/passwords/delete — Form: password
func handleAdminDeletePassword(w http.ResponseWriter, r *http.Request) {
	setAdminCORSHeaders(w, "POST")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}
	if !adminAuthorized(r) {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	pass := r.FormValue("password")
	if pass == "" {
		writeAdminError(w, http.StatusBadRequest, "password is required")
		return
	}

	dbMutex.Lock()
	entry, exists := db.Passwords[pass]
	if !exists || entry == nil {
		dbMutex.Unlock()
		writeAdminError(w, http.StatusNotFound, "password not found")
		return
	}
	if err := persistPasswordChangeLocked(pass, nil, entryDeviceIDs(entry)); err != nil {
		dbMutex.Unlock()
		writeAdminError(w, http.StatusInternalServerError, "failed to save access database")
		return
	}
	disconnectCredentialConnections(pass)
	serverWrapKeys.RemovePassword(pass)
	dbMutex.Unlock()

	writeAdminJSON(w, http.StatusOK, map[string]bool{"success": true})
}

// POST /admin/passwords/unbind-device — открепить одно устройство от пароля
// (снимает WG-пир и слот занятого устройства, не трогая сам пароль).
// Form: password (required), device_id (required).
func handleAdminUnbindDevice(w http.ResponseWriter, r *http.Request) {
	setAdminCORSHeaders(w, "POST")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}
	if !adminAuthorized(r) {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	pass := r.FormValue("password")
	if pass == "" {
		writeAdminError(w, http.StatusBadRequest, "password is required")
		return
	}
	deviceID := r.FormValue("device_id")
	if deviceID == "" {
		writeAdminError(w, http.StatusBadRequest, "device_id is required")
		return
	}

	dbMutex.Lock()
	entry, exists := db.Passwords[pass]
	if !exists || entry == nil {
		dbMutex.Unlock()
		writeAdminError(w, http.StatusNotFound, "password not found")
		return
	}
	updated := *entry
	if err := unbindDeviceLocked(pass, &updated, deviceID); err != nil {
		dbMutex.Unlock()
		writeAdminError(w, http.StatusInternalServerError, "failed to save access database")
		return
	}
	view := toAdminPasswordView(pass, &updated)
	dbMutex.Unlock()

	writeAdminJSON(w, http.StatusOK, view)
}

func registerAdminAPIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/admin/passwords", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			handleAdminListPasswords(w, r)
		case http.MethodPost:
			handleAdminCreatePassword(w, r)
		case http.MethodOptions:
			setAdminCORSHeaders(w, "GET, POST")
			w.WriteHeader(http.StatusOK)
		default:
			writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	})
	mux.HandleFunc("/admin/passwords/deactivate", handleAdminDeactivatePassword)
	mux.HandleFunc("/admin/passwords/activate", handleAdminActivatePassword)
	mux.HandleFunc("/admin/passwords/delete", handleAdminDeletePassword)
	mux.HandleFunc("/admin/passwords/update", handleAdminUpdatePassword)
	mux.HandleFunc("/admin/passwords/unbind-device", handleAdminUnbindDevice)
	registerManageAPIRoutes(mux)
}
