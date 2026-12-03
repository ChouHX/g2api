package service

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/basketikun/chatgpt2api/internal/repository"
)

func newAuthFixture(t *testing.T) (*AuthService, *repository.Repository) {
	t.Helper()
	repo, err := repository.Open("sqlite:///" + filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { repo.Close() })
	return NewAuthService(repo, ""), repo
}

func TestRegisterLoginAndSession(t *testing.T) {
	auth, _ := newAuthFixture(t)
	ctx := context.Background()
	token, user, err := auth.Register(ctx, "alice", "secret123")
	if err != nil {
		t.Fatal(err)
	}
	if user.Role != "user" || user.Credits != 0 {
		t.Fatalf("got user %#v", user)
	}
	identity, err := auth.Authenticate(ctx, "Bearer "+token, true)
	if err != nil {
		t.Fatal(err)
	}
	if identity.ID != user.ID || identity.Name != "alice" {
		t.Fatalf("got identity %#v", identity)
	}
	if _, _, err := auth.Login(ctx, "alice", "wrong"); err == nil {
		t.Fatal("expected login failure for wrong password")
	}
	if _, _, err := auth.Register(ctx, "alice", "secret123"); err != ErrUserExists {
		t.Fatalf("got %v, want ErrUserExists", err)
	}
	if err := auth.Logout(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Authenticate(ctx, "Bearer "+token, false); err != ErrSessionExpired {
		t.Fatalf("got %v, want ErrSessionExpired", err)
	}
}

func TestBootstrapCreatesSingleAdmin(t *testing.T) {
	auth, _ := newAuthFixture(t)
	ctx := context.Background()
	created, generated, err := auth.EnsureBootstrap(ctx, "root", "rootpass")
	if err != nil || !created || generated != "" {
		t.Fatalf("created=%v generated=%q err=%v", created, generated, err)
	}
	again, _, err := auth.EnsureBootstrap(ctx, "root", "rootpass")
	if err != nil || again {
		t.Fatalf("second bootstrap created=%v err=%v", again, err)
	}
	token, user, err := auth.Login(ctx, "root", "rootpass")
	if err != nil || user.Role != "admin" {
		t.Fatalf("login user=%#v err=%v", user, err)
	}
	if _, err := auth.Authenticate(ctx, "Bearer "+token, false); err != nil {
		t.Fatal(err)
	}
}

func TestConsumeAndRedeemCredits(t *testing.T) {
	auth, _ := newAuthFixture(t)
	ctx := context.Background()
	_, user, err := auth.Register(ctx, "bob", "secret123")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := auth.IdentityByUser(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.ConsumeCredits(ctx, identity, 1); err != ErrNotEnoughCredit {
		t.Fatalf("got %v, want ErrNotEnoughCredit", err)
	}
	code, err := auth.CreateRedeemCode(ctx, "", 5, 1, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	credits, err := auth.Redeem(ctx, user.ID, strings.ToLower(code.Code))
	if err != nil {
		t.Fatal(err)
	}
	if credits != 5 {
		t.Fatalf("got credits %d, want 5", credits)
	}
	if _, err := auth.Redeem(ctx, user.ID, code.Code); err == nil {
		t.Fatal("expected redeem failure when code is exhausted")
	}
	remaining, err := auth.ConsumeCredits(ctx, identity, 2)
	if err != nil || remaining != 3 {
		t.Fatalf("remaining=%d err=%v", remaining, err)
	}
	auth.RefundCredits(ctx, identity, 2)
	fresh, err := auth.IdentityByUser(ctx, user.ID)
	if err != nil || fresh.Credits != 5 {
		t.Fatalf("credits=%d err=%v", fresh.Credits, err)
	}
}

func TestAPIKeyBelongsToUser(t *testing.T) {
	auth, _ := newAuthFixture(t)
	ctx := context.Background()
	_, alice, err := auth.Register(ctx, "alice", "secret123")
	if err != nil {
		t.Fatal(err)
	}
	_, bob, err := auth.Register(ctx, "bob", "secret123")
	if err != nil {
		t.Fatal(err)
	}
	item, err := auth.CreateAPIKey(ctx, alice, "脚本", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(item.Key, "sk-") || item.UserID != alice.ID {
		t.Fatalf("got key %#v", item)
	}
	identity, err := auth.Authenticate(ctx, "Bearer "+item.Key, true)
	if err != nil {
		t.Fatal(err)
	}
	if identity.ID != alice.ID || identity.APIKeyID != item.ID {
		t.Fatalf("got identity %#v", identity)
	}
	if err := auth.DeleteAPIKey(ctx, bob, item.ID); err != repository.ErrNotFound {
		t.Fatalf("got %v, want ErrNotFound for another user's key", err)
	}
	if err := auth.DeleteAPIKey(ctx, alice, item.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Authenticate(ctx, "Bearer "+item.Key, false); err == nil {
		t.Fatal("deleted key should not authenticate")
	}
}

func TestPasswordChangeInvalidatesNothingButChangesLogin(t *testing.T) {
	auth, _ := newAuthFixture(t)
	ctx := context.Background()
	_, user, err := auth.Register(ctx, "carol", "secret123")
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.ChangePassword(ctx, user.ID, "wrong", "newsecret"); err == nil {
		t.Fatal("expected old password check")
	}
	if err := auth.ChangePassword(ctx, user.ID, "secret123", "newsecret"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := auth.Login(ctx, "carol", "secret123"); err == nil {
		t.Fatal("old password should stop working")
	}
	if _, _, err := auth.Login(ctx, "carol", "newsecret"); err != nil {
		t.Fatal(err)
	}
}

// 用户体系之前创建的专用密钥没有归属账号，应继续可用且不受额度限制。
func TestLegacyAPIKeyStaysUnlimited(t *testing.T) {
	auth, repo := newAuthFixture(t)
	ctx := context.Background()
	legacy := repository.APIKey{ID: "legacy1", Name: "旧密钥", Role: "user", Key: "sk-legacy", Plan: "free", Route: "web", Enabled: true}
	if err := repo.SaveAPIKey(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	identity, err := auth.Authenticate(ctx, "Bearer sk-legacy", false)
	if err != nil {
		t.Fatal(err)
	}
	if !identity.Legacy || !identity.Unlimited() {
		t.Fatalf("got identity %#v", identity)
	}
	if _, err := auth.ConsumeCredits(ctx, identity, 4); err != nil {
		t.Fatalf("legacy key should not consume credits: %v", err)
	}
}

func TestModelPolicyByPlan(t *testing.T) {
	auth, _ := newAuthFixture(t)
	ctx := context.Background()
	auth.SetModelPolicy("gpt-image-2.6", func(plans []string) []string {
		models := []string{"gpt-image-2.6"}
		for _, plan := range plans {
			if plan == "pro" {
				models = append(models, "gpt-6")
			}
		}
		return models
	})
	_, user, err := auth.Register(ctx, "dave", "secret123")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := auth.IdentityByUser(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !identity.AllowsModel("gpt-image-2.6") {
		t.Fatal("free plan should allow image model")
	}
	if identity.AllowsModel("gpt-6") {
		t.Fatal("free plan should deny text model")
	}
	if caps := identity.Capabilities("gpt-image-2.6"); caps["text"] || caps["audio"] || !caps["image"] {
		t.Fatalf("got capabilities %#v", caps)
	}
	if got := identity.FilterModels([]string{"gpt-6", "gpt-image-2.6"}); len(got) != 1 || got[0] != "gpt-image-2.6" {
		t.Fatalf("got filtered models %#v", got)
	}

	// 升级订阅等级后策略立刻变化，无需改用户自身
	if _, err := auth.UpdateUser(ctx, user.ID, nil, nil, nil, nil, nil, []string{"pro"}, nil); err != nil {
		t.Fatal(err)
	}
	identity, err = auth.IdentityByUser(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !identity.AllowsModel("gpt-6") {
		t.Fatal("pro plan should allow text model")
	}
	if caps := identity.Capabilities("gpt-image-2.6"); !caps["text"] {
		t.Fatalf("text capability should be enabled: %#v", caps)
	}

	// 管理员账号不受策略限制
	admin, err := auth.CreateUser(ctx, "root2", "secret123", "admin", 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	adminIdentity, err := auth.IdentityByUser(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !adminIdentity.AllowsModel("anything") {
		t.Fatal("admin should not be limited")
	}
}

func TestModelPolicyStore(t *testing.T) {
	auth, _ := newAuthFixture(t)
	policy := ModelPolicy{PlanModels: map[string][]string{"free": {"gpt-image-2.6"}}, Default: []string{"gpt-image-2.6"}}
	auth.SetModelPolicyStore(func() ModelPolicy { return policy }, func(next ModelPolicy) (ModelPolicy, error) {
		policy = next
		return next, nil
	})
	if got := auth.ModelPolicy(); len(got.PlanModels["free"]) != 1 {
		t.Fatalf("got policy %#v", got)
	}
	saved, err := auth.SaveModelPolicy(map[string][]string{"pro": {"gpt-image-2.6", "gpt-6"}}, []string{"gpt-image-2.6"})
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.PlanModels["pro"]) != 2 {
		t.Fatalf("got saved policy %#v", saved)
	}
}
