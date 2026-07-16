package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

const (
	deactivatedWorkspaceMarker = "deactivated_workspace"
	authUnavailableMarker      = "auth_unavailable"
	cpaAuthStatusPath          = "/v0/management/auth-files/status"
)

func containsDeactivatedWorkspace(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, deactivatedWorkspaceMarker) ||
		strings.Contains(lower, authUnavailableMarker)
}

func deactivationReason(message string) string {
	lower := strings.ToLower(message)
	if strings.Contains(lower, authUnavailableMarker) {
		return authUnavailableMarker
	}
	return deactivatedWorkspaceMarker
}

func disableCPAAuthName(fileName, authID string) string {
	if name := strings.TrimSpace(fileName); name != "" {
		return name
	}
	return strings.TrimSpace(authID)
}

func resolveCPAAuthDisableName(host HostClient, authID, authIndex, fallbackName string) string {
	if host != nil {
		if authIndex != "" {
			if resp, err := host.GetAuth(authIndex); err == nil {
				if name := strings.TrimSpace(resp.Name); name != "" {
					return name
				}
			}
		}
		if auths, err := host.ListAuths(); err == nil {
			for _, auth := range auths {
				if (authID != "" && auth.ID == authID) || (authIndex != "" && auth.AuthIndex == authIndex) {
					return disableCPAAuthName(auth.Name, authID)
				}
			}
		}
	}
	return disableCPAAuthName(fallbackName, authID)
}

func DisableCPAAuth(host HostClient, cfg Config, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("auth name is required to disable CPA account")
	}
	baseURL := normalizeManagementBaseURL(cfg.ManagementBaseURL)
	key := strings.TrimSpace(cfg.ManagementKey)
	if baseURL == "" || key == "" {
		return errors.New("management_base_url and management_key are required to disable CPA account")
	}
	if host == nil {
		return errors.New("host client is unavailable")
	}

	body, err := json.Marshal(map[string]any{
		"name":     name,
		"disabled": true,
	})
	if err != nil {
		return fmt.Errorf("marshal disable request: %w", err)
	}
	authHeader := key
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		authHeader = "Bearer " + key
	}
	resp, err := host.Do(pluginapi.HTTPRequest{
		Method: http.MethodPatch,
		URL:    baseURL + cpaAuthStatusPath,
		Headers: http.Header{
			"Authorization": []string{authHeader},
			"Content-Type":  []string{"application/json"},
			"Accept":        []string{"application/json"},
		},
		Body: body,
	})
	if err != nil {
		return fmt.Errorf("disable CPA auth request: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("disable CPA auth returned status %d: response body: %s", resp.StatusCode, sanitizedBodySummary(resp.Body))
	}
	return nil
}

func shouldSkipCPADisable(account AccountState) bool {
	return account.Refresh.CPADisabled
}

// WeeklyDisableEntry describes a single account processed by a bulk weekly
// quota disable request.
type WeeklyDisableEntry struct {
	AuthID string `json:"auth_id"`
	Name   string `json:"name"`
	Reason string `json:"reason,omitempty"`
	Error  string `json:"error,omitempty"`
}

// WeeklyDisableResult summarizes a bulk weekly quota disable request.
type WeeklyDisableResult struct {
	Disabled []WeeklyDisableEntry `json:"disabled"`
	Skipped  []WeeklyDisableEntry `json:"skipped"`
	Failed   []WeeklyDisableEntry `json:"failed"`
}

// DisableWeeklyExhaustedAccounts disables every weekly account whose weekly
// window is exhausted via CPA's auth-file status API. Accounts already disabled
// in CPA (HostDisabled) or previously disabled by this plugin (CPADisabled) are
// skipped. It returns a per-account summary of the outcome.
func DisableWeeklyExhaustedAccounts(state *PluginState, host HostClient, now time.Time) (WeeklyDisableResult, error) {
	result := WeeklyDisableResult{
		Disabled: []WeeklyDisableEntry{},
		Skipped:  []WeeklyDisableEntry{},
		Failed:   []WeeklyDisableEntry{},
	}
	if state == nil {
		return result, errors.New("plugin state unavailable")
	}
	if now.IsZero() {
		now = time.Now()
	}
	cfg := state.Config()
	if normalizeManagementBaseURL(cfg.ManagementBaseURL) == "" || strings.TrimSpace(cfg.ManagementKey) == "" {
		return result, errors.New("management_base_url and management_key are required to disable CPA account")
	}
	if host == nil {
		return result, errors.New("host client is unavailable")
	}

	for _, account := range state.Snapshot(now).Accounts {
		if !isWeeklyQuotaExhausted(account, now) {
			continue
		}
		name := resolveCPAAuthDisableName(host, account.AuthID, account.AuthIndex, "")
		if account.Refresh.HostDisabled || shouldSkipCPADisable(account) {
			result.Skipped = append(result.Skipped, WeeklyDisableEntry{
				AuthID: account.AuthID,
				Name:   name,
				Reason: "already_disabled",
			})
			continue
		}
		if err := DisableCPAAuth(host, cfg, name); err != nil {
			redacted := redactSecrets(err.Error())
			state.RecordLog("warn", "account.cpa_disable_failed", "CPA 账号停用失败", map[string]any{
				"auth_id": account.AuthID,
				"name":    name,
				"reason":  "weekly_exhausted",
				"error":   redacted,
			}, now)
			result.Failed = append(result.Failed, WeeklyDisableEntry{
				AuthID: account.AuthID,
				Name:   name,
				Error:  redacted,
			})
			continue
		}
		state.MarkCPADisabled(account.AuthID, account.AuthIndex)
		state.RecordDeactivation(account.AuthID, name, "weekly_exhausted", now)
		_ = persistUserDataFromStore(state)
		state.RecordLog("info", "account.cpa_disabled", "已在 CPA 停用账号", map[string]any{
			"auth_id": account.AuthID,
			"name":    name,
			"reason":  "weekly_exhausted",
		}, now)
		result.Disabled = append(result.Disabled, WeeklyDisableEntry{
			AuthID: account.AuthID,
			Name:   name,
			Reason: "weekly_exhausted",
		})
	}
	return result, nil
}

func needsCPADisableRetry(account AccountState) bool {
	return account.Refresh.AuthFailure &&
		containsDeactivatedWorkspace(account.LastError) &&
		!account.Refresh.CPADisabled
}

// HandleDeactivatedWorkspace marks the account as permanently unavailable and
// disables it in CPA via the management API when configured.
func HandleDeactivatedWorkspace(state *PluginState, host HostClient, authID, authIndex, disableName, message string, now time.Time) {
	if state == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	if message == "" {
		message = deactivatedWorkspaceMarker
	} else if !containsDeactivatedWorkspace(message) {
		message = message + "; " + deactivatedWorkspaceMarker
	}
	message = redactSecrets(message)

	prior := AccountState{}
	for _, account := range state.Snapshot(now).Accounts {
		if (authID != "" && account.AuthID == authID) || (authID == "" && authIndex != "" && account.AuthIndex == authIndex) {
			prior = account
			break
		}
	}
	if shouldSkipCPADisable(prior) {
		return
	}

	alreadyMarked := prior.Refresh.AuthFailure && containsDeactivatedWorkspace(prior.LastError)
	state.RecordRefreshFailure(authID, authIndex, RefreshFailureAuth, message, now)
	if !alreadyMarked {
		name := disableCPAAuthName(disableName, authID)
		reason := deactivationReason(message)
		state.RecordDeactivation(authID, name, reason, now)
		_ = persistUserDataFromStore(state)
		state.RecordLog("warn", "account.deactivated_workspace", "检测到账号停用错误，账号已标记停用", map[string]any{
			"auth_id":    authID,
			"auth_index": authIndex,
			"name":       name,
			"reason":     reason,
		}, now)
	}

	name := disableCPAAuthName(disableName, authID)
	if err := DisableCPAAuth(host, state.Config(), name); err != nil {
		state.RecordLog("warn", "account.cpa_disable_failed", "CPA 账号停用失败", map[string]any{
			"auth_id": authID,
			"name":    name,
			"error":   redactSecrets(err.Error()),
		}, now)
		return
	}
	state.MarkCPADisabled(authID, authIndex)
	_ = persistUserDataFromStore(state)
	state.RecordLog("info", "account.cpa_disabled", "已在 CPA 停用账号", map[string]any{
		"auth_id": authID,
		"name":    name,
	}, now)
}
