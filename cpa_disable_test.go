package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

func TestContainsDeactivatedWorkspace(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"deactivated_workspace", true},
		{"error: Deactivated_Workspace for account", true},
		{"{\"error\":{\"code\":\"deactivated_workspace\"}}", true},
		{"auth_unavailable", true},
		{"error: Auth_Unavailable for account", true},
		{"{\"error\":{\"code\":\"auth_unavailable\"}}", true},
		{"usage_limit_reached", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := containsDeactivatedWorkspace(tt.in); got != tt.want {
			t.Fatalf("containsDeactivatedWorkspace(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestDecodeConfigManagementFields(t *testing.T) {
	cfg, err := DecodeConfig([]byte(`
management_base_url: http://127.0.0.1:8317/
management_key: secret-mgmt-key
`))
	if err != nil {
		t.Fatalf("DecodeConfig returned error: %v", err)
	}
	if cfg.ManagementBaseURL != "http://127.0.0.1:8317" {
		t.Fatalf("ManagementBaseURL = %q, want trimmed URL", cfg.ManagementBaseURL)
	}
	if cfg.ManagementKey != "secret-mgmt-key" {
		t.Fatalf("ManagementKey = %q", cfg.ManagementKey)
	}
}

func TestDecodeConfigRejectsInvalidManagementBaseURL(t *testing.T) {
	if _, err := DecodeConfig([]byte("management_base_url: not-a-url\n")); err == nil {
		t.Fatal("DecodeConfig accepted invalid management_base_url")
	}
	if _, err := DecodeConfig([]byte("management_base_url: ftp://example.com\n")); err == nil {
		t.Fatal("DecodeConfig accepted non-http management_base_url")
	}
}

func TestSettingsFromConfigHidesManagementKey(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ManagementBaseURL = "http://127.0.0.1:8317"
	cfg.ManagementKey = "secret-mgmt-key"
	payload := SettingsFromConfig(cfg)
	if payload.ManagementBaseURL != "http://127.0.0.1:8317" {
		t.Fatalf("ManagementBaseURL = %q", payload.ManagementBaseURL)
	}
	if payload.ManagementKey != "" {
		t.Fatalf("ManagementKey leaked in settings: %q", payload.ManagementKey)
	}
	if !payload.ManagementKeyConfigured {
		t.Fatal("ManagementKeyConfigured = false, want true")
	}
}

func TestConfigFromSettingsKeepsManagementKeyWhenEmpty(t *testing.T) {
	base := DefaultConfig()
	base.ManagementBaseURL = "http://127.0.0.1:8317"
	base.ManagementKey = "keep-me"
	cfg, err := ConfigFromSettings(base, SettingsPayload{
		HandleEnabled:         true,
		MonthlyMode:           MonthlyModeExpiryOrder,
		MaxRefreshConcurrency: 1,
		ManagementBaseURL:     "http://127.0.0.1:8317",
		ManagementKey:         "",
	})
	if err != nil {
		t.Fatalf("ConfigFromSettings returned error: %v", err)
	}
	if cfg.ManagementKey != "keep-me" {
		t.Fatalf("ManagementKey = %q, want keep-me", cfg.ManagementKey)
	}
}

func TestDisableCPAAuthSendsPatch(t *testing.T) {
	host := &fakeHostClient{}
	cfg := DefaultConfig()
	cfg.ManagementBaseURL = "http://127.0.0.1:8317"
	cfg.ManagementKey = "mgmt-secret"
	if err := DisableCPAAuth(host, cfg, "codex-1.json"); err != nil {
		t.Fatalf("DisableCPAAuth returned error: %v", err)
	}
	reqs := host.disableRequests()
	if len(reqs) != 1 {
		t.Fatalf("disable requests = %d, want 1", len(reqs))
	}
	req := reqs[0]
	if req.Method != http.MethodPatch {
		t.Fatalf("Method = %q, want PATCH", req.Method)
	}
	if req.URL != "http://127.0.0.1:8317/v0/management/auth-files/status" {
		t.Fatalf("URL = %q", req.URL)
	}
	if got := req.Headers.Get("Authorization"); got != "Bearer mgmt-secret" {
		t.Fatalf("Authorization = %q", got)
	}
	var body map[string]any
	if err := json.Unmarshal(req.Body, &body); err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	if body["name"] != "codex-1.json" || body["disabled"] != true {
		t.Fatalf("body = %#v", body)
	}
}

func TestDisableCPAAuthRequiresConfig(t *testing.T) {
	host := &fakeHostClient{}
	if err := DisableCPAAuth(host, DefaultConfig(), "codex-1.json"); err == nil {
		t.Fatal("DisableCPAAuth succeeded without management config")
	}
	if got := len(host.disableRequests()); got != 0 {
		t.Fatalf("disable requests = %d, want 0", got)
	}
}

func TestRefreshDeactivatedWorkspaceDisablesCPAAuth(t *testing.T) {
	now := time.Date(2026, 7, 11, 9, 0, 0, 0, time.UTC)
	idToken := makeUnsignedJWT(t, map[string]any{"chatgpt_account_id": "acct-1"})
	host := &fakeHostClient{
		authList: []pluginapi.HostAuthFileEntry{{
			ID: "auth-1", AuthIndex: "idx-1", Name: "codex-1.json", Provider: "codex",
		}},
		authJSON: map[string]json.RawMessage{
			"idx-1": json.RawMessage(`{"access_token":"access-1","id_token":"` + idToken + `"}`),
		},
		httpStatus: http.StatusForbidden,
		httpBody:   []byte(`{"error":{"code":"deactivated_workspace","message":"workspace disabled"}}`),
	}
	cfg := DefaultConfig()
	cfg.ManagementBaseURL = "http://127.0.0.1:8317"
	cfg.ManagementKey = "mgmt-secret"
	store := NewPluginState(cfg)
	refresher := newAdmittedQuotaRefresherForTest(host, store, func() time.Time { return now })
	if err := refresher.RefreshOnce(); err != nil {
		t.Fatalf("RefreshOnce returned error: %v", err)
	}

	account := accountByAuthID(t, store.Snapshot(now), "auth-1")
	if account.Refresh.LastFailureKind != RefreshFailureAuth || !account.Refresh.AuthFailure {
		t.Fatalf("refresh failure = %#v, want auth failure", account.Refresh)
	}
	if !account.Refresh.CPADisabled {
		t.Fatal("CPADisabled = false, want true")
	}
	if !containsDeactivatedWorkspace(account.LastError) {
		t.Fatalf("LastError = %q, want deactivated_workspace", account.LastError)
	}
	reqs := host.disableRequests()
	if len(reqs) != 1 {
		t.Fatalf("disable requests = %d, want 1; urls=%v", len(reqs), host.requestedURLs())
	}
	if !strings.Contains(string(reqs[0].Body), `"name":"codex-1.json"`) {
		t.Fatalf("disable body = %s", reqs[0].Body)
	}

	// Second refresh should not call disable again.
	if err := refresher.RefreshOnce(); err != nil {
		t.Fatalf("second RefreshOnce returned error: %v", err)
	}
	if got := len(host.disableRequests()); got != 1 {
		t.Fatalf("disable requests after retry = %d, want 1", got)
	}
}

func TestRefreshDeactivatedWorkspaceWithoutManagementConfigStillMarksUnavailable(t *testing.T) {
	now := time.Date(2026, 7, 11, 9, 0, 0, 0, time.UTC)
	idToken := makeUnsignedJWT(t, map[string]any{"chatgpt_account_id": "acct-1"})
	host := &fakeHostClient{
		authList: []pluginapi.HostAuthFileEntry{{
			ID: "auth-1", AuthIndex: "idx-1", Name: "codex-1.json", Provider: "codex",
		}},
		authJSON: map[string]json.RawMessage{
			"idx-1": json.RawMessage(`{"access_token":"access-1","id_token":"` + idToken + `"}`),
		},
		httpStatus: http.StatusForbidden,
		httpBody:   []byte(`deactivated_workspace`),
	}
	store := NewPluginState(DefaultConfig())
	refresher := newAdmittedQuotaRefresherForTest(host, store, func() time.Time { return now })
	if err := refresher.RefreshOnce(); err != nil {
		t.Fatalf("RefreshOnce returned error: %v", err)
	}
	account := accountByAuthID(t, store.Snapshot(now), "auth-1")
	if !account.Refresh.AuthFailure {
		t.Fatal("AuthFailure = false, want true")
	}
	if account.Refresh.CPADisabled {
		t.Fatal("CPADisabled = true, want false")
	}
	if got := len(host.disableRequests()); got != 0 {
		t.Fatalf("disable requests = %d, want 0", got)
	}
}

func TestRefreshDueOnceRetriesPendingCPADisable(t *testing.T) {
	now := time.Date(2026, 7, 11, 9, 0, 0, 0, time.UTC)
	host := &fakeHostClient{
		authList: []pluginapi.HostAuthFileEntry{{
			ID: "auth-1", AuthIndex: "idx-1", Name: "codex-1.json", Provider: "codex",
		}},
	}
	cfg := DefaultConfig()
	cfg.ManagementBaseURL = "http://127.0.0.1:8317"
	cfg.ManagementKey = "mgmt-secret"
	store := NewPluginState(cfg)
	store.UpsertQuota(AccountState{
		AuthID:    "auth-1",
		AuthIndex: "idx-1",
		Provider:  "codex",
		LastError: "deactivated_workspace",
		Refresh: AccountRefreshState{
			AuthFailure:     true,
			LastFailureKind: RefreshFailureAuth,
		},
	})
	// Keep refresh active so RefreshDueOnce proceeds past the activity gate.
	store.RecordCodexActivity(now)

	refresher := newAdmittedQuotaRefresherForTest(host, store, func() time.Time { return now })
	if err := refresher.RefreshDueOnce(); err != nil {
		t.Fatalf("RefreshDueOnce returned error: %v", err)
	}
	reqs := host.disableRequests()
	if len(reqs) != 1 {
		t.Fatalf("disable requests = %d, want 1; urls=%v", len(reqs), host.requestedURLs())
	}
	if !strings.Contains(string(reqs[0].Body), `"name":"codex-1.json"`) {
		t.Fatalf("disable body = %s", reqs[0].Body)
	}
	account := accountByAuthID(t, store.Snapshot(now), "auth-1")
	if !account.Refresh.CPADisabled {
		t.Fatal("CPADisabled = false, want true after retry")
	}

	if err := refresher.RefreshDueOnce(); err != nil {
		t.Fatalf("second RefreshDueOnce returned error: %v", err)
	}
	if got := len(host.disableRequests()); got != 1 {
		t.Fatalf("disable requests after success = %d, want 1", got)
	}
}

func TestRefreshDeactivatedWorkspaceRetriesAfterDisableFailure(t *testing.T) {
	now := time.Date(2026, 7, 11, 9, 0, 0, 0, time.UTC)
	idToken := makeUnsignedJWT(t, map[string]any{"chatgpt_account_id": "acct-1"})
	disableURL := "http://127.0.0.1:8317" + cpaAuthStatusPath
	host := &fakeHostClient{
		authList: []pluginapi.HostAuthFileEntry{{
			ID: "auth-1", AuthIndex: "idx-1", Name: "codex-1.json", Provider: "codex",
		}},
		authJSON: map[string]json.RawMessage{
			"idx-1": json.RawMessage(`{"access_token":"access-1","id_token":"` + idToken + `"}`),
		},
		httpStatus: http.StatusForbidden,
		httpBody:   []byte(`deactivated_workspace`),
		responseByURL: map[string]pluginapi.HTTPResponse{
			disableURL: {StatusCode: http.StatusInternalServerError, Headers: http.Header{}, Body: []byte(`temporary`)},
		},
	}
	cfg := DefaultConfig()
	cfg.ManagementBaseURL = "http://127.0.0.1:8317"
	cfg.ManagementKey = "mgmt-secret"
	store := NewPluginState(cfg)
	refresher := newAdmittedQuotaRefresherForTest(host, store, func() time.Time { return now })
	if err := refresher.RefreshOnce(); err != nil {
		t.Fatalf("RefreshOnce returned error: %v", err)
	}
	if got := len(host.disableRequests()); got != 1 {
		t.Fatalf("disable requests after failure = %d, want 1", got)
	}
	account := accountByAuthID(t, store.Snapshot(now), "auth-1")
	if account.Refresh.CPADisabled {
		t.Fatal("CPADisabled = true after failed disable, want false")
	}

	delete(host.responseByURL, disableURL)
	store.RecordCodexActivity(now)
	if err := refresher.RefreshDueOnce(); err != nil {
		t.Fatalf("RefreshDueOnce returned error: %v", err)
	}
	if got := len(host.disableRequests()); got != 2 {
		t.Fatalf("disable requests after retry = %d, want 2", got)
	}
	account = accountByAuthID(t, store.Snapshot(now), "auth-1")
	if !account.Refresh.CPADisabled {
		t.Fatal("CPADisabled = false after successful retry, want true")
	}
}

func TestUsageDeactivatedWorkspaceDisablesCPAAuth(t *testing.T) {
	now := time.Date(2026, 7, 11, 9, 0, 0, 0, time.UTC)
	host := &fakeHostClient{
		authList: []pluginapi.HostAuthFileEntry{{
			ID: "auth-1", AuthIndex: "idx-1", Name: "codex-1.json", Provider: "codex",
		}},
	}
	cfg := DefaultConfig()
	cfg.ManagementBaseURL = "http://127.0.0.1:8317"
	cfg.ManagementKey = "mgmt-secret"
	store := NewPluginState(cfg)
	store.UpsertQuota(AccountState{AuthID: "auth-1", AuthIndex: "idx-1", Provider: "codex"})

	record := pluginapi.UsageRecord{
		Provider:  "codex",
		AuthID:    "auth-1",
		AuthIndex: "idx-1",
		Failed:    true,
		Failure: pluginapi.UsageFailure{
			StatusCode: 403,
			Body:       `{"detail":"deactivated_workspace"}`,
		},
	}
	HandleUsageFeedback(store, host, record, now)

	account := accountByAuthID(t, store.Snapshot(now), "auth-1")
	if !account.Refresh.AuthFailure {
		t.Fatal("AuthFailure = false, want true")
	}
	if !account.Refresh.CPADisabled {
		t.Fatal("CPADisabled = false, want true")
	}
	if account.Circuit.FailureCount != 0 {
		t.Fatalf("circuit FailureCount = %d, want 0 (should skip circuit path)", account.Circuit.FailureCount)
	}
	reqs := host.disableRequests()
	if len(reqs) != 1 {
		t.Fatalf("disable requests = %d, want 1", len(reqs))
	}
	if !strings.Contains(string(reqs[0].Body), `"name":"codex-1.json"`) {
		t.Fatalf("disable body = %s", reqs[0].Body)
	}
}

func TestRefreshAuthUnavailableDisablesCPAAuth(t *testing.T) {
	now := time.Date(2026, 7, 11, 9, 0, 0, 0, time.UTC)
	idToken := makeUnsignedJWT(t, map[string]any{"chatgpt_account_id": "acct-1"})
	host := &fakeHostClient{
		authList: []pluginapi.HostAuthFileEntry{{
			ID: "auth-1", AuthIndex: "idx-1", Name: "codex-1.json", Provider: "codex",
		}},
		authJSON: map[string]json.RawMessage{
			"idx-1": json.RawMessage(`{"access_token":"access-1","id_token":"` + idToken + `"}`),
		},
		httpStatus: http.StatusForbidden,
		httpBody:   []byte(`{"error":{"code":"auth_unavailable","message":"auth unavailable"}}`),
	}
	cfg := DefaultConfig()
	cfg.ManagementBaseURL = "http://127.0.0.1:8317"
	cfg.ManagementKey = "mgmt-secret"
	store := NewPluginState(cfg)
	refresher := newAdmittedQuotaRefresherForTest(host, store, func() time.Time { return now })
	if err := refresher.RefreshOnce(); err != nil {
		t.Fatalf("RefreshOnce returned error: %v", err)
	}

	account := accountByAuthID(t, store.Snapshot(now), "auth-1")
	if account.Refresh.LastFailureKind != RefreshFailureAuth || !account.Refresh.AuthFailure {
		t.Fatalf("refresh failure = %#v, want auth failure", account.Refresh)
	}
	if !account.Refresh.CPADisabled {
		t.Fatal("CPADisabled = false, want true")
	}
	if !containsDeactivatedWorkspace(account.LastError) {
		t.Fatalf("LastError = %q, want auth_unavailable", account.LastError)
	}
	if !strings.Contains(strings.ToLower(account.LastError), authUnavailableMarker) {
		t.Fatalf("LastError = %q, want auth_unavailable marker preserved", account.LastError)
	}
	reqs := host.disableRequests()
	if len(reqs) != 1 {
		t.Fatalf("disable requests = %d, want 1; urls=%v", len(reqs), host.requestedURLs())
	}
	if !strings.Contains(string(reqs[0].Body), `"name":"codex-1.json"`) {
		t.Fatalf("disable body = %s", reqs[0].Body)
	}

	if err := refresher.RefreshOnce(); err != nil {
		t.Fatalf("second RefreshOnce returned error: %v", err)
	}
	if got := len(host.disableRequests()); got != 1 {
		t.Fatalf("disable requests after retry = %d, want 1", got)
	}
}

func TestUsageAuthUnavailableDisablesCPAAuth(t *testing.T) {
	now := time.Date(2026, 7, 11, 9, 0, 0, 0, time.UTC)
	host := &fakeHostClient{
		authList: []pluginapi.HostAuthFileEntry{{
			ID: "auth-1", AuthIndex: "idx-1", Name: "codex-1.json", Provider: "codex",
		}},
	}
	cfg := DefaultConfig()
	cfg.ManagementBaseURL = "http://127.0.0.1:8317"
	cfg.ManagementKey = "mgmt-secret"
	store := NewPluginState(cfg)
	store.UpsertQuota(AccountState{AuthID: "auth-1", AuthIndex: "idx-1", Provider: "codex"})

	record := pluginapi.UsageRecord{
		Provider:  "codex",
		AuthID:    "auth-1",
		AuthIndex: "idx-1",
		Failed:    true,
		Failure: pluginapi.UsageFailure{
			StatusCode: 403,
			Body:       `{"detail":"auth_unavailable"}`,
		},
	}
	HandleUsageFeedback(store, host, record, now)

	account := accountByAuthID(t, store.Snapshot(now), "auth-1")
	if !account.Refresh.AuthFailure {
		t.Fatal("AuthFailure = false, want true")
	}
	if !account.Refresh.CPADisabled {
		t.Fatal("CPADisabled = false, want true")
	}
	if account.Circuit.FailureCount != 0 {
		t.Fatalf("circuit FailureCount = %d, want 0 (should skip circuit path)", account.Circuit.FailureCount)
	}
	if !strings.Contains(strings.ToLower(account.LastError), authUnavailableMarker) {
		t.Fatalf("LastError = %q, want auth_unavailable", account.LastError)
	}
	reqs := host.disableRequests()
	if len(reqs) != 1 {
		t.Fatalf("disable requests = %d, want 1", len(reqs))
	}
	if !strings.Contains(string(reqs[0].Body), `"name":"codex-1.json"`) {
		t.Fatalf("disable body = %s", reqs[0].Body)
	}
}

func TestDeactivationReason(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"auth_unavailable", authUnavailableMarker},
		{`{"error":{"code":"auth_unavailable"}}`, authUnavailableMarker},
		{"deactivated_workspace", deactivatedWorkspaceMarker},
		{`{"error":{"code":"deactivated_workspace"}}`, deactivatedWorkspaceMarker},
		{"", deactivatedWorkspaceMarker},
	}
	for _, tt := range tests {
		if got := deactivationReason(tt.in); got != tt.want {
			t.Fatalf("deactivationReason(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestHandleDeactivatedWorkspaceRecordsHistory(t *testing.T) {
	now := time.Date(2026, 7, 11, 9, 0, 0, 0, time.UTC)
	host := &fakeHostClient{}
	store := NewPluginState(DefaultConfig())
	store.UpsertQuota(AccountState{AuthID: "auth-1", AuthIndex: "idx-1", Provider: "codex"})

	HandleDeactivatedWorkspace(store, host, "auth-1", "idx-1", "codex-1.json", `{"error":{"code":"deactivated_workspace"}}`, now)
	snapshot := store.Snapshot(now)
	if len(snapshot.Deactivations) != 1 {
		t.Fatalf("deactivations = %d, want 1", len(snapshot.Deactivations))
	}
	rec := snapshot.Deactivations[0]
	if !rec.Time.Equal(now) {
		t.Fatalf("Time = %v, want %v", rec.Time, now)
	}
	if rec.AuthID != "auth-1" {
		t.Fatalf("AuthID = %q, want auth-1", rec.AuthID)
	}
	if rec.Name != "codex-1.json" {
		t.Fatalf("Name = %q, want codex-1.json", rec.Name)
	}
	if rec.Reason != deactivatedWorkspaceMarker {
		t.Fatalf("Reason = %q, want %s", rec.Reason, deactivatedWorkspaceMarker)
	}
	account := accountByAuthID(t, snapshot, "auth-1")
	if account.Refresh.CPADisabled {
		t.Fatal("CPADisabled = true without management config, want false")
	}

	// alreadyMarked path: AuthFailure + marker, CPADisabled still false → no duplicate record.
	HandleDeactivatedWorkspace(store, host, "auth-1", "idx-1", "codex-1.json", `{"error":{"code":"deactivated_workspace"}}`, now.Add(time.Minute))
	if got := len(store.Snapshot(now).Deactivations); got != 1 {
		t.Fatalf("deactivations after alreadyMarked = %d, want 1", got)
	}
}

func TestHandleAuthUnavailableRecordsHistory(t *testing.T) {
	now := time.Date(2026, 7, 11, 10, 0, 0, 0, time.UTC)
	host := &fakeHostClient{}
	cfg := DefaultConfig()
	cfg.ManagementBaseURL = "http://127.0.0.1:8317"
	cfg.ManagementKey = "mgmt-secret"
	store := NewPluginState(cfg)
	store.UpsertQuota(AccountState{AuthID: "auth-2", AuthIndex: "idx-2", Provider: "codex"})

	HandleDeactivatedWorkspace(store, host, "auth-2", "idx-2", "codex-2.json", `{"detail":"auth_unavailable"}`, now)
	snapshot := store.Snapshot(now)
	if len(snapshot.Deactivations) != 1 {
		t.Fatalf("deactivations = %d, want 1", len(snapshot.Deactivations))
	}
	rec := snapshot.Deactivations[0]
	if rec.Name != "codex-2.json" {
		t.Fatalf("Name = %q, want codex-2.json", rec.Name)
	}
	if rec.Reason != authUnavailableMarker {
		t.Fatalf("Reason = %q, want %s", rec.Reason, authUnavailableMarker)
	}

	payload := BuildStatusPayload(snapshot, nil)
	if len(payload.Deactivations) != 1 {
		t.Fatalf("payload deactivations = %d, want 1", len(payload.Deactivations))
	}
	if payload.Deactivations[0].Reason != authUnavailableMarker {
		t.Fatalf("payload reason = %q", payload.Deactivations[0].Reason)
	}
}

func weeklyExhaustedAccount(id, authIndex string, weeklyReset time.Time) AccountState {
	account := weeklyAccount(id, 5, weeklyReset, false)
	account.AuthIndex = authIndex
	account.Quota.LongWindow.Exhausted = true
	return account
}

func TestDisableWeeklyExhaustedAccountsDisablesOnlyExhaustedWeekly(t *testing.T) {
	now := time.Date(2026, 7, 11, 9, 0, 0, 0, time.UTC)
	host := &fakeHostClient{
		authList: []pluginapi.HostAuthFileEntry{
			{ID: "weekly-exhausted", AuthIndex: "idx-we", Name: "codex-we.json", Provider: "codex"},
			{ID: "weekly-ok", AuthIndex: "idx-ok", Name: "codex-ok.json", Provider: "codex"},
			{ID: "monthly-exhausted", AuthIndex: "idx-me", Name: "codex-me.json", Provider: "codex"},
		},
	}
	cfg := DefaultConfig()
	cfg.ManagementBaseURL = "http://127.0.0.1:8317"
	cfg.ManagementKey = "mgmt-secret"
	store := NewPluginState(cfg)

	store.UpsertQuota(weeklyExhaustedAccount("weekly-exhausted", "idx-we", now.Add(24*time.Hour)))

	ok := weeklyAccount("weekly-ok", 5, now.Add(24*time.Hour), false)
	ok.AuthIndex = "idx-ok"
	store.UpsertQuota(ok)

	monthly := monthlyAccount("monthly-exhausted", 5, now.Add(240*time.Hour))
	monthly.AuthIndex = "idx-me"
	monthly.Quota.LongWindow.Exhausted = true
	store.UpsertQuota(monthly)

	result, err := DisableWeeklyExhaustedAccounts(store, host, now)
	if err != nil {
		t.Fatalf("DisableWeeklyExhaustedAccounts returned error: %v", err)
	}
	if len(result.Disabled) != 1 || result.Disabled[0].AuthID != "weekly-exhausted" {
		t.Fatalf("disabled = %#v, want only weekly-exhausted", result.Disabled)
	}
	if result.Disabled[0].Name != "codex-we.json" {
		t.Fatalf("disabled name = %q, want codex-we.json", result.Disabled[0].Name)
	}
	if len(result.Skipped) != 0 || len(result.Failed) != 0 {
		t.Fatalf("skipped=%#v failed=%#v, want empty", result.Skipped, result.Failed)
	}

	reqs := host.disableRequests()
	if len(reqs) != 1 {
		t.Fatalf("disable requests = %d, want 1; urls=%v", len(reqs), host.requestedURLs())
	}
	var body map[string]any
	if err := json.Unmarshal(reqs[0].Body, &body); err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	if body["name"] != "codex-we.json" || body["disabled"] != true {
		t.Fatalf("body = %#v, want disable codex-we.json", body)
	}

	snapshot := store.Snapshot(now)
	account := accountByAuthID(t, snapshot, "weekly-exhausted")
	if !account.Refresh.CPADisabled {
		t.Fatal("CPADisabled = false, want true after disable")
	}
	found := false
	for _, rec := range snapshot.Deactivations {
		if rec.AuthID == "weekly-exhausted" && rec.Reason == "weekly_exhausted" {
			found = true
		}
	}
	if !found {
		t.Fatalf("deactivations = %#v, want weekly_exhausted record", snapshot.Deactivations)
	}
}

func TestDisableWeeklyExhaustedAccountsSkipsAlreadyDisabled(t *testing.T) {
	now := time.Date(2026, 7, 11, 9, 0, 0, 0, time.UTC)
	host := &fakeHostClient{
		authList: []pluginapi.HostAuthFileEntry{
			{ID: "weekly-host-disabled", AuthIndex: "idx-hd", Name: "codex-hd.json", Provider: "codex"},
		},
	}
	cfg := DefaultConfig()
	cfg.ManagementBaseURL = "http://127.0.0.1:8317"
	cfg.ManagementKey = "mgmt-secret"
	store := NewPluginState(cfg)

	blocked := weeklyExhaustedAccount("weekly-host-disabled", "idx-hd", now.Add(24*time.Hour))
	blocked.LastSuccessAt = time.Time{}
	blocked.Refresh.HostDisabled = true
	store.UpsertQuota(blocked)

	result, err := DisableWeeklyExhaustedAccounts(store, host, now)
	if err != nil {
		t.Fatalf("DisableWeeklyExhaustedAccounts returned error: %v", err)
	}
	if len(result.Disabled) != 0 || len(result.Failed) != 0 {
		t.Fatalf("disabled=%#v failed=%#v, want empty", result.Disabled, result.Failed)
	}
	if len(result.Skipped) != 1 || result.Skipped[0].AuthID != "weekly-host-disabled" {
		t.Fatalf("skipped = %#v, want weekly-host-disabled", result.Skipped)
	}
	if got := len(host.disableRequests()); got != 0 {
		t.Fatalf("disable requests = %d, want 0", got)
	}
}

func TestDisableWeeklyExhaustedAccountsRequiresManagementConfig(t *testing.T) {
	now := time.Date(2026, 7, 11, 9, 0, 0, 0, time.UTC)
	host := &fakeHostClient{}
	store := NewPluginState(DefaultConfig())
	store.UpsertQuota(weeklyExhaustedAccount("weekly-exhausted", "idx-we", now.Add(24*time.Hour)))

	if _, err := DisableWeeklyExhaustedAccounts(store, host, now); err == nil {
		t.Fatal("DisableWeeklyExhaustedAccounts succeeded without management config")
	}
	if got := len(host.disableRequests()); got != 0 {
		t.Fatalf("disable requests = %d, want 0", got)
	}
}
