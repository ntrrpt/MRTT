package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var errCallsGone = errors.New("provider call no longer exists")
var errMAXAuthorize = errors.New("MAX authorization failed")
var errMAXStartCall = errors.New("MAX call creation failed")
var errMAXReadTURN = errors.New("MAX TURN parameters unavailable")

func (p *accountBindingProvider) callLease(ctx context.Context, grant bindingGrant, account maxAccount, token string) (bindingLease, error) {
	var lease bindingLease
	sessionData, _ := json.Marshal(map[string]any{
		"auth_token": token, "client_type": "SDK_JS", "client_version": "1.1",
		"device_id": account.DeviceID, "version": 3,
	})
	// This is the provider's Calls exchange name. It always receives the
	// separate authorization above from an authenticated account session.
	var login map[string]json.RawMessage
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if login, err = p.postCalls(ctx, "auth.anonymLogin", url.Values{"session_data": {string(sessionData)}}); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return lease, fmt.Errorf("%w: %w", errMAXAuthorize, ctx.Err())
		case <-time.After(time.Duration(250*(attempt+1)) * time.Millisecond):
		}
	}
	if err != nil {
		return lease, fmt.Errorf("%w: %w", errMAXAuthorize, err)
	}
	var sessionKey string
	if json.Unmarshal(login["session_key"], &sessionKey) != nil || sessionKey == "" {
		return lease, errMAXAuthorize
	}
	newConversation := account.ConversationID == ""
	var startErr error
	if newConversation {
		id := newCallID()
		payload, _ := json.Marshal(map[string]any{"chat_id": account.GroupID, "is_video": false})
		var started map[string]json.RawMessage
		started, startErr = p.postCalls(ctx, "vchat.startConversation", url.Values{
			"session_key": {sessionKey}, "conversationId": {id},
			"isVideo": {"false"}, "protocolVersion": {"5"}, "payload": {string(payload)},
		})
		// MAX often refuses startConversation (1114) yet serves TURN for the local id.
		for _, field := range []string{"id", "conversationId"} {
			var returned string
			if json.Unmarshal(started[field], &returned) == nil && maxConversationID.MatchString(returned) {
				id = returned
				break
			}
		}
		account.ConversationID = id
	}
	response, err := p.postCalls(ctx, "vchat.getConversationParams", url.Values{
		"session_key": {sessionKey}, "conversationId": {account.ConversationID},
	})
	if err != nil {
		return lease, fmt.Errorf("%w: %w", errMAXReadTURN, errors.Join(err, startErr))
	}
	lease = parseCallsTURNParameters(response)
	if lease.Username == "" || lease.Password == "" || len(lease.URLs) == 0 {
		return bindingLease{}, errors.Join(errMAXReadTURN, startErr)
	}
	lease.ExpiresAt = min(time.Now().Add(2*time.Minute).Unix(), grant.ExpiresAt)
	if !validBindingLease(lease, grant) {
		return bindingLease{}, errors.Join(errMAXReadTURN, startErr)
	}
	if newConversation {
		if err := p.store.save(grant.Account, account); err != nil {
			return bindingLease{}, err
		}
	}
	return lease, nil
}

func (p *accountBindingProvider) postCalls(ctx context.Context, method string, values url.Values) (map[string]json.RawMessage, error) {
	return p.postProviderCalls(ctx, p.calls, maxWebOrigin, "CNHIJPLGDIHBABABA", method, values)
}

func (p *accountBindingProvider) postProviderCalls(ctx context.Context, endpoint, origin, application, method string, values url.Values) (map[string]json.RawMessage, error) {
	values.Set("method", method)
	values.Set("format", "JSON")
	values.Set("application_key", application)
	return p.postProviderForm(ctx, endpoint, origin, method, values)
}

func (p *accountBindingProvider) postProviderForm(ctx context.Context, endpoint, origin, method string, values url.Values) (map[string]json.RawMessage, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(values.Encode()))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", origin)
	if origin == maxWebOrigin {
		request.Header.Set("Accept", "*/*")
		request.Header.Set("Referer", maxWebOrigin+"/")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Sec-Fetch-Dest", "empty")
		request.Header.Set("Sec-Fetch-Site", "cross-site")
	}
	response, err := p.http.Do(request)
	if err != nil {
		return nil, fmt.Errorf("Calls %s: request failed", method)
	}
	defer response.Body.Close()
	const maxCallsResponse = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxCallsResponse+1))
	var out map[string]json.RawMessage
	if err != nil || len(raw) > maxCallsResponse || response.StatusCode != http.StatusOK ||
		json.Unmarshal(raw, &out) != nil || len(out) == 0 {
		return nil, fmt.Errorf("Calls %s: invalid response", method)
	}
	// Calls reports errors either flat or nested: {"error":{"error_code":951,"error_msg":"Call not found"}}.
	var refusal struct {
		Code    json.RawMessage `json:"error_code"`
		Message string          `json:"error_msg"`
	}
	json.Unmarshal(out["error"], &refusal)
	if len(refusal.Code) == 0 {
		json.Unmarshal(out["error_code"], &refusal.Code)
		json.Unmarshal(out["error_msg"], &refusal.Message)
	}
	code := strings.Trim(string(refusal.Code), `"`)
	// VK answers 951; MAX answers 300 "not.found.conversation" once the call has ended.
	if method == "vchat.getConversationParams" && (code == "951" || code == "300" && strings.Contains(refusal.Message, "not.found")) {
		return nil, errCallsGone
	}
	for _, field := range []string{"error", "error_code", "error_msg"} {
		switch string(out[field]) {
		case "", "null", "false", "0", `"0"`, `""`:
		default:
			if len(refusal.Message) > 120 {
				refusal.Message = refusal.Message[:120]
			}
			return nil, fmt.Errorf("Calls %s: provider refused operation (%s %s)", method, code, refusal.Message)
		}
	}
	return out, nil
}

func parseCallsTURNParameters(response map[string]json.RawMessage) bindingLease {
	type server struct {
		User       string          `json:"username"`
		Password   string          `json:"password"`
		Credential string          `json:"credential"`
		URLs       json.RawMessage `json:"urls"`
		URL        string          `json:"url"`
	}
	var turn server
	if json.Unmarshal(response["turn_server"], &turn) == nil && turn.User != "" {
		lease := maxTURNLease(turn.User, turn.Password, turn.Credential, turn.URL, turn.URLs)
		if len(lease.URLs) > 0 && lease.Password != "" {
			return lease
		}
	}
	for _, field := range []string{"turn_servers", "iceServers"} {
		var servers []server
		if json.Unmarshal(response[field], &servers) == nil {
			for _, turn := range servers {
				lease := maxTURNLease(turn.User, turn.Password, turn.Credential, turn.URL, turn.URLs)
				if len(lease.URLs) > 0 && lease.Username != "" && lease.Password != "" {
					return lease
				}
			}
		}
	}
	return bindingLease{}
}

func maxTURNLease(user, password, credential, address string, raw json.RawMessage) bindingLease {
	if credential != "" {
		password = credential
	}
	var addresses []string
	if json.Unmarshal(raw, &addresses) != nil {
		if json.Unmarshal(raw, &address) != nil && address == "" {
			return bindingLease{}
		}
		addresses = []string{address}
	}
	if len(addresses) == 0 && address != "" {
		addresses = []string{address}
	}
	lease := bindingLease{Username: user, Password: password}
	for _, address := range addresses {
		address = strings.TrimSpace(address)
		scheme, _, hasScheme := strings.Cut(address, ":")
		if hasScheme && (strings.EqualFold(scheme, "turn") || strings.EqualFold(scheme, "turns")) && len(lease.URLs) < 8 {
			lease.URLs = append(lease.URLs, address)
		}
	}
	return lease
}

func newCallID() string {
	var id [16]byte
	rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}
