package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateBind(t *testing.T) {
	for _, value := range []string{"127.0.0.1", "0.0.0.0", "::1", "::", "fe80::1%eth0", "localhost"} {
		if err := validateBind(value); err != nil {
			t.Errorf("validateBind(%q) = %v", value, err)
		}
	}
	for _, value := range []string{"127.0.0.1:8080", "localhost:3000", "[::1]", "1.2.3.4/24", "127.0.0.1 192.168.1.1"} {
		if err := validateBind(value); err == nil {
			t.Errorf("validateBind(%q) = nil, want error", value)
		}
	}
}

func TestLoadBind(t *testing.T) {
	t.Setenv("CHATGPT2API_AUTH_KEY", "test-key")
	t.Setenv("PORT", "3999")
	path := filepath.Join(t.TempDir(), "config.yaml")

	t.Setenv("BIND_ADDR", " 127.0.0.1 ")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Bind != "127.0.0.1" || cfg.Port != "3999" {
		t.Fatalf("Bind = %q, Port = %q", cfg.Bind, cfg.Port)
	}

	t.Setenv("BIND_ADDR", "127.0.0.1:8080")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "PORT") {
		t.Fatalf("Load error = %v, want hint about PORT", err)
	}
}

func TestUpdateAuthKeepsAdminCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("auth:\n  allow_register: true\n  admin_username: root\n  admin_password: rootpass\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Update(map[string]any{"auth": map[string]any{"allow_register": false}}); err != nil {
		t.Fatal(err)
	}
	if cfg.Auth.AllowRegister {
		t.Fatal("allow_register should be false after update")
	}
	reloaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Auth.AdminUsername != "root" || reloaded.Auth.AdminPassword != "rootpass" {
		t.Fatalf("admin credentials lost: %#v", reloaded.Auth)
	}
	if reloaded.Auth.AllowRegister {
		t.Fatal("allow_register should stay false")
	}
}

func TestModelPolicyFor(t *testing.T) {
	settings := ModelSettings{
		PlanModels: map[string][]string{"free": {"gpt-image-2.6"}, "pro": {"gpt-image-2.6", "gpt-6"}},
		Default:    []string{"gpt-image-2.6"},
	}
	if got := settings.ModelPolicyFor([]string{"free"}, "gpt-image-2.6"); len(got) != 1 || got[0] != "gpt-image-2.6" {
		t.Fatalf("free plan = %#v", got)
	}
	if got := settings.ModelPolicyFor([]string{"pro"}, "gpt-image-2.6"); len(got) != 2 {
		t.Fatalf("pro plan = %#v", got)
	}
	// 多等级取并集
	if got := settings.ModelPolicyFor([]string{"free", "pro"}, "gpt-image-2.6"); len(got) != 2 {
		t.Fatalf("union = %#v", got)
	}
	// 未知等级回落到默认，默认为空时只开放生图
	if got := settings.ModelPolicyFor([]string{"unknown"}, "gpt-image-2.6"); len(got) != 1 || got[0] != "gpt-image-2.6" {
		t.Fatalf("fallback = %#v", got)
	}
	empty := ModelSettings{}
	if got := empty.ModelPolicyFor(nil, "gpt-image-2.6"); len(got) != 1 || got[0] != "gpt-image-2.6" {
		t.Fatalf("empty = %#v", got)
	}
}

func TestUpdateModelPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := cfg.UpdateModelPolicy(map[string][]string{" free ": {" gpt-image-2.6 ", "gpt-image-2.6"}}, []string{"gpt-image-2.6"})
	if err != nil {
		t.Fatal(err)
	}
	models := policy["models"].(map[string]any)
	plans := models["plan_models"].(map[string][]string)
	if len(plans["free"]) != 1 {
		t.Fatalf("got plans %#v", plans)
	}
	reloaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.ModelsForPlans([]string{"free"}); len(got) != 1 || got[0] != "gpt-image-2.6" {
		t.Fatalf("reloaded = %#v", got)
	}
}
