package terminal

import (
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/pkg/rpc"
)

func TestTerminalCredentialAPIKeyLifecycle(t *testing.T) {
	if err := dbcore.Initialize(); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	key, _, err := accounts.CreateAPIKey(accounts.CreateAPIKeyInput{
		UserUUID: "terminal-test-user",
		Name:     "terminal test",
		Scopes:   []string{rpc.ScopeTerminalAccess},
	})
	if err != nil {
		t.Fatalf("create api key: %v", err)
	}
	t.Cleanup(func() { _ = accounts.DeleteAPIKey(key.ID) })

	credential := &terminalCredential{apiKeyID: key.ID}
	if !credential.valid() {
		t.Fatal("enabled api key should be valid")
	}

	// 禁用后旧快照必须失效：已建立的终端不能继续沿用被撤销的 Key。
	disabled := false
	if _, err := accounts.UpdateAPIKey(key.ID, accounts.UpdateAPIKeyInput{Enabled: &disabled}); err != nil {
		t.Fatalf("disable api key: %v", err)
	}
	if credential.valid() {
		t.Fatal("credential must be invalid after the api key is disabled")
	}

	// 删除后同样失效。
	if err := accounts.DeleteAPIKey(key.ID); err != nil {
		t.Fatalf("delete api key: %v", err)
	}
	if credential.valid() {
		t.Fatal("credential must be invalid after the api key is deleted")
	}
}

func TestTerminalCredentialUnknownAPIKey(t *testing.T) {
	if err := dbcore.Initialize(); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	credential := &terminalCredential{apiKeyID: "does-not-exist"}
	if credential.valid() {
		t.Fatal("unknown api key id must not be valid")
	}
}

func TestTerminalCredentialEmpty(t *testing.T) {
	if (&terminalCredential{}).valid() {
		t.Fatal("empty credential must not be valid")
	}
	var nilCredential *terminalCredential
	if nilCredential.valid() {
		t.Fatal("nil credential must not be valid")
	}
}

func TestTerminalCredentialRecheckInterval(t *testing.T) {
	terminalCredentialRecheckNanos.Store(int64(time.Millisecond))
	t.Cleanup(func() { terminalCredentialRecheckNanos.Store(0) })

	if got := terminalCredentialRecheckInterval(); got != time.Millisecond {
		t.Fatalf("recheck interval = %v, want 1ms", got)
	}
}
