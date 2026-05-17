package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/store/sqlitestore"
	"github.com/eliminyro/secretctl/internal/store/syncstore"
)

func TestEffectiveOffline_Default(t *testing.T) {
	t.Setenv("SECRETCTL_OFFLINE", "")
	offlineFlag = false
	t.Cleanup(func() { offlineFlag = false })

	if effectiveOffline(config.Config{}) {
		t.Error("expected offline=false with no flag/env/cfg")
	}
}

func TestEffectiveOffline_Flag(t *testing.T) {
	t.Setenv("SECRETCTL_OFFLINE", "")
	offlineFlag = true
	t.Cleanup(func() { offlineFlag = false })

	if !effectiveOffline(config.Config{}) {
		t.Error("expected offline=true when --offline flag set")
	}
}

func TestEffectiveOffline_Env(t *testing.T) {
	offlineFlag = false
	t.Cleanup(func() { offlineFlag = false })
	for _, v := range []string{"1", "true", "TRUE", "True"} {
		t.Setenv("SECRETCTL_OFFLINE", v)
		if !effectiveOffline(config.Config{}) {
			t.Errorf("expected offline=true for SECRETCTL_OFFLINE=%q", v)
		}
	}
	t.Setenv("SECRETCTL_OFFLINE", "0")
	if effectiveOffline(config.Config{}) {
		t.Error("expected offline=false for SECRETCTL_OFFLINE=0")
	}
}

func TestEffectiveOffline_Config(t *testing.T) {
	t.Setenv("SECRETCTL_OFFLINE", "")
	offlineFlag = false
	t.Cleanup(func() { offlineFlag = false })

	if !effectiveOffline(config.Config{Offline: true}) {
		t.Error("expected offline=true when cfg.Offline set")
	}
}

func TestLoadStoreFromConfig_OfflineSkipsRemote(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")

	cfg := config.Config{
		Store:   config.StoreConfig{LocalPath: dbPath},
		Remote:  config.RemoteConfig{URL: "https://remote.example", Token: "tok"},
		Offline: true,
	}

	st, err := loadStoreFromConfig(cfg)
	if err != nil {
		t.Fatalf("loadStoreFromConfig: %v", err)
	}
	defer func() { _ = st.Close() }()

	if _, ok := st.(*syncstore.Store); ok {
		t.Fatal("expected local-only store when offline, got *syncstore.Store")
	}
	if _, ok := st.(*sqlitestore.Store); !ok {
		t.Fatalf("expected *sqlitestore.Store, got %T", st)
	}
}

func TestLoadStoreFromConfig_OnlineWrapsRemote(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")

	t.Setenv("SECRETCTL_OFFLINE", "")
	offlineFlag = false
	t.Cleanup(func() { offlineFlag = false })

	cfg := config.Config{
		Store:  config.StoreConfig{LocalPath: dbPath},
		Remote: config.RemoteConfig{URL: "https://remote.example", Token: "tok"},
	}

	st, err := loadStoreFromConfig(cfg)
	if err != nil {
		t.Fatalf("loadStoreFromConfig: %v", err)
	}
	defer func() { _ = st.Close() }()

	if _, ok := st.(*syncstore.Store); !ok {
		t.Fatalf("expected *syncstore.Store when online with remote URL, got %T", st)
	}
}

func TestLoadStoreFromConfig_OfflineNoRemoteStillLocal(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")

	cfg := config.Config{
		Store:   config.StoreConfig{LocalPath: dbPath},
		Offline: true,
	}

	st, err := loadStoreFromConfig(cfg)
	if err != nil {
		t.Fatalf("loadStoreFromConfig: %v", err)
	}
	defer func() { _ = st.Close() }()

	if _, ok := st.(*sqlitestore.Store); !ok {
		t.Fatalf("expected *sqlitestore.Store, got %T", st)
	}
}

func TestServe_RejectsOffline(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	dbPath := filepath.Join(dir, "test.db")

	yaml := "offline: true\nstore:\n  local_path: " + dbPath + "\n"
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	oldCfg := cfgFile
	cfgFile = cfgPath
	t.Cleanup(func() { cfgFile = oldCfg })

	t.Setenv("SECRETCTL_OFFLINE", "")
	offlineFlag = false
	t.Cleanup(func() { offlineFlag = false })

	buf := new(bytes.Buffer)
	rootCmd.SetArgs([]string{"serve"})
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)

	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected serve to error in offline mode")
	}
	if !strings.Contains(err.Error(), "offline") {
		t.Errorf("expected error to mention offline, got: %v", err)
	}
}
