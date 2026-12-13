package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"
)

// ==================== База данных и Бот ====================

type ClientDevice struct {
	DeviceID  string `json:"device_id"`
	DownBytes int64  `json:"down_bytes"` // скачано устройством
	UpBytes   int64  `json:"up_bytes"`   // отдано устройством
	OwnerID   string `json:"owner_id,omitempty"`
	// RawIP — адрес клиента в подсети MRTT. Пусто у старых записей —
	// назначается при первом подключении.
	RawIP                string `json:"raw_ip,omitempty"`
	RawOwnerID           string `json:"raw_owner_id,omitempty"`
	SubscriptionDeviceID string `json:"subscription_device_id,omitempty"`
}

type PasswordEntry struct {
	SubscriptionID     string      `json:"subscription_id,omitempty"`
	SubscriptionAdded  int64       `json:"subscription_added,omitempty"`
	SubscriptionSource string      `json:"subscription_source,omitempty"`
	AppRouting         *appRouting `json:"app_routing,omitempty"`
	Label              string      `json:"label,omitempty"` // понятное имя в боте
	DeviceID           string      `json:"device_id"`       // Для обратной совместимости, если нужно
	DeviceIDs          []string    `json:"device_ids"`      // Список привязанных deviceID
	MaxDevices         int         `json:"max_devices"`     // -1: без лимита; 0: старый лимит в одно устройство
	ExpiresAt          int64       `json:"expires_at"`      // unix timestamp
	DownBytes          int64       `json:"down_bytes"`      // скачано клиентом
	UpBytes            int64       `json:"up_bytes"`        // отдано клиентом
	VkHash             string      `json:"vk_hash,omitempty"`
	Ports              string      `json:"ports,omitempty"` // "dtls,wg,tun"
	IsDeactivated      bool        `json:"is_deactivated,omitempty"`
	GroupID            string      `json:"group_id,omitempty"`
}

func passwordEntryHasDevice(entry *PasswordEntry, deviceID string) bool {
	if entry == nil {
		return false
	}
	if entry.DeviceID == deviceID {
		return true
	}
	for _, id := range entry.DeviceIDs {
		if id == deviceID {
			return true
		}
	}
	return false
}

func deviceOwnerIDLocked(deviceID string) (string, bool) {
	dev := db.Devices[deviceID]
	if dev == nil {
		return "", true
	}
	owners := make(map[string]struct{}, 2)
	if dev.OwnerID != "" {
		owners[dev.OwnerID] = struct{}{}
	}
	if dev.RawOwnerID != "" {
		owners[dev.RawOwnerID] = struct{}{}
	}
	for password, entry := range db.Passwords {
		if passwordEntryHasDevice(entry, deviceID) {
			owners[wrapKeyID(password)] = struct{}{}
		}
	}
	if len(owners) > 1 {
		return "", false
	}
	for ownerID := range owners {
		return ownerID, true
	}
	return "", true
}

func authorizeDeviceOwnerLocked(deviceID, password string, isMain bool, entry *PasswordEntry) bool {
	dev := db.Devices[deviceID]
	if dev == nil {
		return true
	}
	ownerID, consistent := deviceOwnerIDLocked(deviceID)
	if !consistent {
		return false
	}
	requestedOwnerID := wrapKeyID(password)
	if ownerID != "" {
		return ownerID == requestedOwnerID
	}
	return isMain || passwordEntryHasDevice(entry, deviceID)
}

func setDeviceOwner(dev *ClientDevice, password string) {
	if dev != nil {
		dev.OwnerID = wrapKeyID(password)
	}
}

func generatedOwnerEntryLocked(dev *ClientDevice, deviceID string) *PasswordEntry {
	if dev == nil {
		return nil
	}
	if dev.OwnerID != "" {
		for password, entry := range db.Passwords {
			if wrapKeyID(password) == dev.OwnerID && passwordEntryHasDevice(entry, deviceID) {
				return entry
			}
		}
		return nil
	}
	var ownerPassword string
	var ownerEntry *PasswordEntry
	for password, entry := range db.Passwords {
		if !passwordEntryHasDevice(entry, deviceID) {
			continue
		}
		if ownerEntry != nil && password != ownerPassword {
			return nil
		}
		ownerPassword = password
		ownerEntry = entry
	}
	if ownerEntry != nil {
		dev.OwnerID = wrapKeyID(ownerPassword)
	}
	return ownerEntry
}

func entryDeviceIDs(entry *PasswordEntry) []string {
	if entry == nil {
		return nil
	}
	ids := append([]string(nil), entry.DeviceIDs...)
	if len(ids) == 0 && entry.DeviceID != "" && entry.DeviceID != "multi" {
		ids = append(ids, entry.DeviceID)
	}
	return ids
}

func removeEntryDeviceBinding(entry *PasswordEntry, deviceID string) {
	ids := entryDeviceIDs(entry)
	filtered := ids[:0]
	for _, id := range ids {
		if id != deviceID {
			filtered = append(filtered, id)
		}
	}
	entry.DeviceIDs = filtered
	switch len(filtered) {
	case 0:
		entry.DeviceID = ""
	case 1:
		entry.DeviceID = filtered[0]
	default:
		entry.DeviceID = "multi"
	}
}

func reconcileDeviceOwnershipLocked() {
	claims := make(map[string]map[string]struct{})
	for password, entry := range db.Passwords {
		ownerID := wrapKeyID(password)
		for _, deviceID := range entryDeviceIDs(entry) {
			if claims[deviceID] == nil {
				claims[deviceID] = make(map[string]struct{})
			}
			claims[deviceID][ownerID] = struct{}{}
		}
	}
	for deviceID, owners := range claims {
		dev := db.Devices[deviceID]
		if dev == nil {
			for password, entry := range db.Passwords {
				if _, claimed := owners[wrapKeyID(password)]; claimed {
					removeEntryDeviceBinding(entry, deviceID)
				}
			}
			continue
		}
		knownOwner := dev.OwnerID
		if knownOwner == "" {
			knownOwner = dev.RawOwnerID
		}
		if knownOwner == "" && len(owners) == 1 {
			for ownerID := range owners {
				knownOwner = ownerID
			}
			dev.OwnerID = knownOwner
		}
		if knownOwner == "" || len(owners) > 1 {
			for _, entry := range db.Passwords {
				removeEntryDeviceBinding(entry, deviceID)
			}
			delete(db.Devices, deviceID)
			log.Printf("[SECURITY] Удалена неоднозначная привязка устройства %s", deviceID)
			continue
		}
		dev.OwnerID = knownOwner
		for password, entry := range db.Passwords {
			if passwordEntryHasDevice(entry, deviceID) && wrapKeyID(password) != knownOwner {
				removeEntryDeviceBinding(entry, deviceID)
			}
		}
	}
}

func (entry *PasswordEntry) deviceLimit() int {
	if entry.MaxDevices == -1 || entry.MaxDevices > 0 {
		return entry.MaxDevices
	}
	return 1
}

func (entry *PasswordEntry) canConnectAndBind(deviceID string) bool {
	limit := entry.deviceLimit()

	// Сначала проверяем, привязано ли уже это устройство
	for _, id := range entry.DeviceIDs {
		if id == deviceID {
			return true
		}
	}

	// Для обратной совместимости
	if len(entry.DeviceIDs) == 0 && entry.DeviceID != "" {
		if entry.DeviceID == deviceID {
			entry.DeviceIDs = []string{deviceID}
			return true
		}
		if limit == 1 {
			return false
		}
		entry.DeviceIDs = append(entry.DeviceIDs, entry.DeviceID)
	}

	// Если есть свободное место под новое устройство
	if limit == -1 || len(entry.DeviceIDs) < limit {
		entry.DeviceIDs = append(entry.DeviceIDs, deviceID)
		if len(entry.DeviceIDs) == 1 {
			entry.DeviceID = deviceID
		} else {
			entry.DeviceID = "multi"
		}
		return true
	}

	return false
}

// Трафик главного пароля (владельца)
var (
	mainPassDown int64
	mainPassUp   int64
)

// Онлайн-статус устройств
var (
	activeDevices   = make(map[string]int32) // deviceID -> кол-во активных коннектов
	activeDevicesMu sync.Mutex
)

type Database struct {
	Subscriptions   map[string]managedSubscription `json:"subscriptions,omitempty"`
	profileKeys     map[string]string              // derived index protected by dbMutex
	OwnerAppRouting *appRouting                    `json:"-"`
	MainPassword    string                         `json:"-"`
	Passwords       map[string]*PasswordEntry      `json:"passwords"`
	Devices         map[string]*ClientDevice       `json:"devices"`
	Groups          []clientGroup                  `json:"groups,omitempty"`
	RoutingRules    []routingRule                  `json:"routing_rules,omitempty"`
	LocalProxy      *localProxyState               `json:"local_proxy,omitempty"`
}

var (
	db      *Database
	dbMutex sync.Mutex
	dbFile  string
)

var serverWrapKeys = newWrapKeyStore()

const (
	passChars            = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"
	generatedPasswordLen = 16
)

func generatePassword() (string, error) {
	b := make([]byte, generatedPasswordLen)
	randomBytes := make([]byte, len(b))
	if _, err := rand.Read(randomBytes); err != nil {
		return "", err
	}
	for i, raw := range randomBytes {
		b[i] = passChars[int(raw)%len(passChars)]
	}
	return string(b), nil
}

func nextPasswordLabel() string {
	return fmt.Sprintf("Доступ %d", len(db.Passwords)+1)
}

type wrapKeyEntry struct {
	id  string
	key []byte
}

type wrapKeyStore struct {
	mu      sync.RWMutex
	entries []wrapKeyEntry
}

func newWrapKeyStore() *wrapKeyStore {
	return &wrapKeyStore{}
}

func deriveWrapKey(password string) ([]byte, error) {
	if password == "" {
		return nil, errors.New("empty password")
	}
	key := make([]byte, wrapKeyLen)
	reader := hkdf.New(
		sha256.New,
		[]byte(password),
		[]byte("WDTT-WRAP-v1"),
		[]byte("rtp-obfs/chacha20poly1305"),
	)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("derive wrap key: %w", err)
	}
	return key, nil
}

func wrapKeyID(password string) string {
	sum := sha256.Sum256([]byte("WDTT-WRAP-ID-v1\x00" + password))
	return hex.EncodeToString(sum[:8])
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (s *wrapKeyStore) SetPasswords(mainPassword string, generated []string) error {
	next := make([]wrapKeyEntry, 0, len(generated)+1)
	seen := make(map[string]struct{}, len(generated)+1)

	if mainPassword != "" {
		key, err := deriveWrapKey(mainPassword)
		if err != nil {
			return err
		}
		id := "pass:" + wrapKeyID(mainPassword)
		next = append(next, wrapKeyEntry{id: id, key: key})
		seen[id] = struct{}{}
	}

	for _, password := range generated {
		if password == "" {
			continue
		}
		id := "pass:" + wrapKeyID(password)
		if _, exists := seen[id]; exists {
			continue
		}
		key, err := deriveWrapKey(password)
		if err != nil {
			for _, entry := range next {
				zeroBytes(entry.key)
			}
			return err
		}
		next = append(next, wrapKeyEntry{id: id, key: key})
		seen[id] = struct{}{}
	}

	s.mu.Lock()
	old := s.entries
	s.entries = next
	s.mu.Unlock()
	for _, entry := range old {
		evictAEAD(entry.key)
		zeroBytes(entry.key)
	}
	return nil
}

func (s *wrapKeyStore) AddPassword(password string) error {
	key, err := deriveWrapKey(password)
	if err != nil {
		return err
	}
	id := "pass:" + wrapKeyID(password)

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range s.entries {
		if entry.id == id {
			zeroBytes(key)
			return nil
		}
	}
	s.entries = append(s.entries, wrapKeyEntry{id: id, key: key})
	return nil
}

func (s *wrapKeyStore) RemovePassword(password string) {
	id := "pass:" + wrapKeyID(password)

	s.mu.Lock()
	defer s.mu.Unlock()
	for i, entry := range s.entries {
		if entry.id != id {
			continue
		}
		evictAEAD(entry.key)
		zeroBytes(entry.key)
		copy(s.entries[i:], s.entries[i+1:])
		s.entries[len(s.entries)-1] = wrapKeyEntry{}
		s.entries = s.entries[:len(s.entries)-1]
		return
	}
}

func (s *wrapKeyStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries)
}

func (s *wrapKeyStore) Unwrap(raw, dst []byte) ([]byte, string, int, error) {
	if !obfsIsRTPPacket(raw) {
		return nil, "", 0, errors.New("wrap: non-obfs packet")
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.entries) == 0 {
		return nil, "", 0, errors.New("wrap: no active keys")
	}
	for _, entry := range s.entries {
		m, err := obfsUnwrapPacket(entry.key, raw, dst)
		if err == nil {
			return append([]byte(nil), entry.key...), entry.id, m, nil
		}
	}
	return nil, "", 0, errors.New("wrap: auth failed")
}

func refreshWrapKeysFromDBLocked() error {
	passwords := make([]string, 0, len(db.Passwords))
	for password, entry := range db.Passwords {
		if (entry.SubscriptionID != "" || !isPasswordExpired(entry)) && !entry.IsDeactivated {
			passwords = append(passwords, password)
		}
	}
	return serverWrapKeys.SetPasswords(db.MainPassword, passwords)
}

func reloadDB() error {
	dbMutex.Lock()
	defer dbMutex.Unlock()

	data, err := os.ReadFile(dbFile)
	if err != nil {
		return fmt.Errorf("read db file: %w", err)
	}

	oldDB := db

	newDB := &Database{
		Passwords: make(map[string]*PasswordEntry),
		Devices:   make(map[string]*ClientDevice),
	}
	if err := json.Unmarshal(data, newDB); err != nil {
		return fmt.Errorf("parse db json: %w", err)
	}

	newDB.MainPassword = oldDB.MainPassword
	if newDB.Passwords == nil {
		newDB.Passwords = make(map[string]*PasswordEntry)
	}
	if newDB.Devices == nil {
		newDB.Devices = make(map[string]*ClientDevice)
	}

	db = newDB
	for password, oldEntry := range oldDB.Passwords {
		entry := newDB.Passwords[password]
		if entry == nil || entry.IsDeactivated || isPasswordExpired(entry) {
			disconnectCredentialConnections(password)
			continue
		}
		for _, id := range entryDeviceIDs(oldEntry) {
			if !passwordEntryHasDevice(entry, id) || newDB.Devices[id] == nil {
				disconnectCredentialDeviceConnections(password, id)
			}
		}
	}

	// Очищаем истёкшие
	cleanupExpiredPasswordsLocked()

	// Обновляем криптографические WRAP-ключи в памяти
	if err := refreshWrapKeysFromDBLocked(); err != nil {
		return fmt.Errorf("refresh wrap keys: %w", err)
	}

	return nil
}

func initDB(dir, mainPass string) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		log.Fatalf("[DB] Не удалось создать каталог: %v", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		log.Fatalf("[DB] Не удалось защитить каталог: %v", err)
	}
	dbFile = filepath.Join(dir, "passwords.json")
	db = &Database{
		Passwords: make(map[string]*PasswordEntry),
		Devices:   make(map[string]*ClientDevice),
	}
	data, err := os.ReadFile(dbFile)
	if err == nil {
		if err := json.Unmarshal(data, db); err != nil {
			log.Fatalf("[DB] Повреждён %s: %v", dbFile, err)
		}
	} else if !os.IsNotExist(err) {
		log.Fatalf("[DB] Не удалось прочитать %s: %v", dbFile, err)
	}
	if db.Passwords == nil {
		db.Passwords = make(map[string]*PasswordEntry)
	}
	if db.Devices == nil {
		db.Devices = make(map[string]*ClientDevice)
	}
	db.MainPassword = mainPass
	if err := saveDB(); err != nil {
		log.Fatalf("[DB] Не удалось сохранить базу: %v", err)
	}
	if err := refreshWrapKeysFromDBLocked(); err != nil {
		log.Fatalf("[WRAP] init keys: %v", err)
	}
}

func importLegacyAccess(password string) error {
	dbMutex.Lock()
	defer dbMutex.Unlock()

	if db.Passwords[password] != nil {
		return nil
	}
	entry := &PasswordEntry{Label: "Прежний профиль", MaxDevices: -1}
	owner := wrapKeyID(password)
	for id, device := range db.Devices {
		if device != nil && (device.OwnerID == owner || device.RawOwnerID == owner) {
			entry.DeviceIDs = append(entry.DeviceIDs, id)
		}
	}
	sort.Strings(entry.DeviceIDs)
	return persistPasswordChangeLocked(password, entry, nil)
}

// persistPasswordChangeLocked saves an admin or user access change before
// exposing it to the active transport. dbMutex protects this transition.
func persistPasswordChangeLocked(password string, entry *PasswordEntry, removedDevices []string) error {
	next := *db
	next.Passwords = maps.Clone(db.Passwords)
	if entry == nil {
		delete(next.Passwords, password)
	} else {
		next.Passwords[password] = entry
	}
	if len(removedDevices) != 0 {
		next.Devices = maps.Clone(db.Devices)
		for _, id := range removedDevices {
			if owner, ok := deviceOwnerIDLocked(id); ok && (owner == "" || owner == wrapKeyID(password)) {
				delete(next.Devices, id)
			}
		}
	}
	if err := saveDatabase(&next); err != nil {
		return err
	}
	if _, existed := db.Passwords[password]; next.profileKeys != nil && existed != (entry != nil) {
		if entry == nil {
			delete(next.profileKeys, profileKeyID(password))
		} else {
			next.profileKeys[profileKeyID(password)] = password
		}
	}
	db = &next
	return nil
}

func saveDB() error {
	return saveDatabase(db)
}

func saveDatabase(database *Database) error {
	return saveDatabaseWithDirSync(database, (*os.File).Sync)
}

func saveDatabaseWithDirSync(database *Database, syncDir func(*os.File) error) error {
	data, err := json.MarshalIndent(database, "", "  ")
	if err != nil {
		log.Printf("[DB] Ошибка сериализации: %v", err)
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dbFile), ".passwords-*.tmp")
	if err != nil {
		log.Printf("[DB] Ошибка временного файла: %v", err)
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		log.Printf("[DB] Ошибка атомарного сохранения: %v", err)
		return err
	}
	dir, err := os.Open(filepath.Dir(dbFile))
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := os.Rename(tmpName, dbFile); err != nil {
		log.Printf("[DB] Ошибка атомарного сохранения: %v", err)
		return err
	}
	// The new file is already visible. A sync failure affects crash durability;
	// rolling back only the caller's in-memory state would undo the commit there.
	if err := syncDir(dir); err != nil {
		log.Printf("[DB] База обновлена, но синхронизация каталога не удалась: %v", err)
	}
	return nil
}

func expiryAfterDays(days int) int64 {
	if days == 0 {
		return 0
	}
	return time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix()
}

func isPasswordExpired(entry *PasswordEntry) bool {
	if entry == nil {
		return true
	}
	if entry.ExpiresAt == 0 {
		return false // бессрочный
	}
	return time.Now().Unix() >= entry.ExpiresAt
}

var rawSubnet = netip.MustParsePrefix(rawServerCIDR).Masked()

func isRawClientIP(value string) bool {
	ip, err := netip.ParseAddr(value)
	if err != nil || !rawSubnet.Contains(ip) || value == rawServerAddr {
		return false
	}
	last := ip.As4()[3]
	return last > 0 && last < 255
}

func getNextRawIP() string {
	used := make(map[string]bool)
	for _, dev := range db.Devices {
		if dev.RawIP != "" {
			used[dev.RawIP] = true
		}
	}
	for addr := rawSubnet.Addr(); rawSubnet.Contains(addr); addr = addr.Next() {
		ip := addr.String()
		if isRawClientIP(ip) && !used[ip] {
			return ip
		}
	}
	return ""
}

func cleanupExpiredPasswordsLocked() int {
	removed := 0
	for p, entry := range db.Passwords {
		if entry != nil && entry.SubscriptionID != "" {
			if accessExpiredLocked(entry) || accessDisabledLocked(entry) {
				disconnectCredentialConnections(p)
			}
			continue
		}
		if isPasswordExpired(entry) {
			disconnectCredentialConnections(p)
			if entry != nil {
				deviceIDs := append([]string(nil), entry.DeviceIDs...)
				if len(deviceIDs) == 0 && entry.DeviceID != "" && entry.DeviceID != "multi" {
					deviceIDs = append(deviceIDs, entry.DeviceID)
				}
				for _, deviceID := range deviceIDs {
					delete(db.Devices, deviceID)
				}
			}
			delete(db.Passwords, p)
			delete(db.profileKeys, profileKeyID(p))
			serverWrapKeys.RemovePassword(p)
			removed++
		}
	}
	return removed
}

func cleanupExpiredPasswords() int {
	dbMutex.Lock()
	defer dbMutex.Unlock()
	removed := cleanupExpiredPasswordsLocked()
	if removed > 0 {
		saveDB()
	}
	return removed
}

func expiredPasswordJanitor(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if removed := cleanupExpiredPasswords(); removed > 0 {
				log.Printf("[DB] Удалено истёкших паролей: %d", removed)
			}
		}
	}
}
