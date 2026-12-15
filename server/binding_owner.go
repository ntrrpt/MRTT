package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func (s *maxAccountStore) listAccounts() (map[string]string, error) {
	files, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	accounts := make(map[string]string)
	for _, file := range files {
		name := file.Name()
		if !file.Type().IsRegular() || filepath.Ext(name) != ".enc" {
			continue
		}
		id := name[:len(name)-4]
		if !maxAccountID.MatchString(id) {
			continue
		}
		account, err := s.load(id)
		if err != nil {
			continue
		}
		accounts[id] = "max"
		if account.Transport == "vk" {
			accounts[id] = "vk"
		}
	}
	return accounts, nil
}

func (s *maxAccountStore) issueBindings(path string, input io.Reader) (map[string]string, error) {
	var request struct {
		Accounts []string `json:"accounts"`
		Peer     string   `json:"peer"`
		Days     int      `json:"days"`
		Password string   `json:"password"`
	}
	if json.NewDecoder(io.LimitReader(input, 4096)).Decode(&request) != nil ||
		len(request.Accounts) > 2 || request.Days < 1 || request.Days > 365 ||
		len(request.Password) == 0 || len(request.Password) > 256 {
		return nil, errors.New("invalid binding request")
	}
	host, port, err := net.SplitHostPort(request.Peer)
	portNum, portErr := strconv.Atoi(port)
	if err != nil || host == "" || len(host) > 253 || portErr != nil || portNum < 1 || portNum > 65535 {
		return nil, errors.New("invalid binding peer")
	}
	lock, err := lockServerFile(path + ".lock")
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	registry, err := readBindingRegistry(path)
	if err != nil {
		return nil, err
	}
	result := make(map[string]string)
	now := time.Now()
	passwordID := wrapKeyID(request.Password)
	for key, grant := range registry.Grants {
		// The config's accounts are replaced as a whole; an empty list unbinds it.
		if grant.ExpiresAt <= now.Unix() || grant.PasswordID == passwordID {
			delete(registry.Grants, key)
		}
	}
	for _, id := range request.Accounts {
		if !maxAccountID.MatchString(id) {
			return nil, errors.New("invalid account ID")
		}
		account, err := s.load(id)
		if err != nil {
			return nil, err
		}
		provider := "max"
		if account.Transport == "vk" {
			provider = "vk"
		}
		if result[provider] != "" || registry.Sockets[provider] != "" {
			return nil, errors.New("expected one built-in account per provider")
		}
		secret := bindingSecret(provider, request.Password)
		digest := sha256.Sum256(secret[:])
		registry.Grants[hex.EncodeToString(digest[:])] = bindingGrant{
			Provider: provider, Account: id, Peer: request.Peer,
			ExpiresAt: now.Add(time.Duration(request.Days) * 24 * time.Hour).Unix(), PasswordID: passwordID,
		}
		result[provider] = base64.RawURLEncoding.EncodeToString(secret[:])
	}
	if err := writeBindingRegistry(path, registry); err != nil {
		return nil, err
	}
	return result, nil
}

// turnBindingsPath is the registry the admin API keeps in step with config
// lifetimes; empty when this server has no TURN bindings.
var turnBindingsPath string

// syncBindingExpiry gives a config's existing grants its new lifetime. Grants
// carry their own expiry (capped at 365 days), so extending a config without
// changing its accounts used to leave the old binding term in force.
func syncBindingExpiry(path, passwordID string, expiresAt int64, now time.Time) error {
	if path == "" || passwordID == "" {
		return nil
	}
	lock, err := lockServerFileWait(path+".lock", 3*time.Second)
	if err != nil {
		return err
	}
	defer lock.Close()
	registry, err := readBindingRegistry(path)
	if err != nil {
		return err
	}
	if !syncGrantExpiry(registry.Grants, passwordID, expiresAt, now) {
		return nil
	}
	return writeBindingRegistry(path, registry)
}

func syncGrantExpiry(grants map[string]bindingGrant, passwordID string, expiresAt int64, now time.Time) bool {
	until := now.Add(365 * 24 * time.Hour).Unix()
	if expiresAt != 0 && expiresAt < until {
		until = expiresAt
	}
	changed := false
	for key, grant := range grants {
		if grant.PasswordID == passwordID && grant.ExpiresAt != until {
			grant.ExpiresAt = until
			grants[key] = grant
			changed = true
		}
	}
	return changed
}

// bindingSecret is derived from the config password, so the app computes the same
// key from an ordinary config link and binding an account never changes the link.
func bindingSecret(provider, password string) [32]byte {
	return sha256.Sum256([]byte("mrtt-turn-binding\x00" + provider + "\x00" + password))
}

// migrateBindingKeys moves grants issued with random keys (the old links) under
// the key derived from their config password, so the app finds them from an
// ordinary config link. Grants whose password is gone are left untouched.
func migrateBindingKeys(path string) error {
	lock, err := lockServerFile(path + ".lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	registry, err := readBindingRegistry(path)
	if err != nil {
		return err
	}
	passwords := map[string]string{}
	dbMutex.Lock()
	if db != nil {
		if db.MainPassword != "" {
			passwords[wrapKeyID(db.MainPassword)] = db.MainPassword
		}
		for password := range db.Passwords {
			passwords[wrapKeyID(password)] = password
		}
	}
	dbMutex.Unlock()
	changed := false
	for key, grant := range registry.Grants {
		password, ok := passwords[grant.PasswordID]
		if !ok || grant.PasswordID == "" {
			continue
		}
		secret := bindingSecret(grant.Provider, password)
		digest := sha256.Sum256(secret[:])
		derived := hex.EncodeToString(digest[:])
		if derived == key {
			continue
		}
		// The newest grant of a config and provider wins when several old links exist.
		if existing, ok := registry.Grants[derived]; !ok || existing.ExpiresAt < grant.ExpiresAt {
			registry.Grants[derived] = grant
		}
		delete(registry.Grants, key)
		changed = true
	}
	if !changed {
		return nil
	}
	return writeBindingRegistry(path, registry)
}

// listConfigBindings answers, for each config password in the request (same order),
// which VK/MAX account the server issues TURN from, so the app shows and keeps the choice.
func listConfigBindings(path string, input io.Reader) ([]map[string]string, error) {
	var request struct {
		Passwords []string `json:"passwords"`
	}
	if json.NewDecoder(io.LimitReader(input, 1<<20)).Decode(&request) != nil || len(request.Passwords) > 4096 {
		return nil, errors.New("invalid binding list request")
	}
	result := make([]map[string]string, len(request.Passwords))
	index := make(map[string]int, len(request.Passwords))
	for i, password := range request.Passwords {
		result[i] = map[string]string{}
		index[wrapKeyID(password)] = i
	}
	registry, err := readBindingRegistry(path)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	for _, grant := range registry.Grants {
		if i, ok := index[grant.PasswordID]; ok && grant.PasswordID != "" && grant.ExpiresAt > now {
			result[i][grant.Provider] = grant.Account
		}
	}
	return result, nil
}

func (s *maxAccountStore) removeAccount(path, id string) error {
	accountLock, err := s.lock(id)
	if err != nil {
		return err
	}
	defer accountLock.Close()
	registryLock, err := lockServerFile(path + ".lock")
	if err != nil {
		return err
	}
	defer registryLock.Close()
	registry, err := readBindingRegistry(path)
	if err != nil {
		return err
	}
	for key, grant := range registry.Grants {
		if grant.Account == id && registry.Sockets[grant.Provider] == "" {
			delete(registry.Grants, key)
		}
	}
	if err := writeBindingRegistry(path, registry); err != nil {
		return err
	}
	err = os.Remove(filepath.Join(s.dir, id+".enc"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func writeBindingRegistry(path string, registry bindingRegistry) error {
	data, err := json.Marshal(registry)
	if err != nil {
		return err
	}
	if len(data) > 2<<20 {
		return errors.New("binding registry is full")
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".turn-bindings-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
