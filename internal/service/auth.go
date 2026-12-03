package service

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/basketikun/chatgpt2api/internal/repository"
	"github.com/google/uuid"
)

var (
	ErrUnauthorized    = errors.New("账号或密码不正确")
	ErrSessionExpired  = errors.New("登录已失效，请重新登录")
	ErrDisabled        = errors.New("账号已被停用")
	ErrNotEnoughCredit = errors.New("生图次数不足，请先兑换")
	ErrUserExists      = errors.New("这个用户名已经被占用了")
)

const (
	sessionTTL        = 30 * 24 * time.Hour
	passwordIter      = 120000
	passwordKeyLength = 32
	sessionPrefix     = "s_"
)

// RegistrationPolicy 控制站点是否开放自助注册。
type RegistrationPolicy struct {
	AllowRegister bool
}

// Identity 是请求上下文里的登录主体：既可能是网页登录会话，也可能是用户自建 API Key。
type Identity struct {
	ID      string
	Name    string
	Role    string
	Plans   []string
	Routes  []string
	Credits int
	// Models 为空表示不限制可用模型；非空时只能调用列表内的模型。
	Models   []string
	APIKeyID string
	// Legacy 表示用户体系之前创建的专用密钥，没有归属账号，按不限次数处理。
	Legacy bool
}

func (i Identity) IsAdmin() bool { return i.Role == "admin" }

// AllowsModel 判断该主体是否可以使用指定模型；空列表视为不限制。
func (i Identity) AllowsModel(model string) bool {
	if len(i.Models) == 0 || i.IsAdmin() {
		return true
	}
	for _, item := range i.Models {
		if item == model {
			return true
		}
	}
	return false
}

// FilterModels 按白名单过滤模型列表；不限制时原样返回。
func (i Identity) FilterModels(models []string) []string {
	if len(i.Models) == 0 || i.IsAdmin() {
		return models
	}
	result := make([]string, 0, len(models))
	for _, model := range models {
		if i.AllowsModel(model) {
			result = append(result, model)
		}
	}
	return result
}

// Capabilities 汇总该主体可用的能力，供前端决定展示哪些创作模式。
func (i Identity) Capabilities(imageModel string) map[string]bool {
	text := len(i.Models) == 0 || i.IsAdmin()
	for _, model := range i.Models {
		if model != imageModel {
			text = true
		}
	}
	audio := text
	for _, model := range i.Models {
		if model == "gpt-tts" || model == "gpt-transcribe" {
			audio = true
		}
	}
	return map[string]bool{"text": text, "image": i.AllowsModel(imageModel), "audio": audio}
}

// ModelDeniedMessage 是模型不在白名单时的统一提示。
func ModelDeniedMessage(model string) string {
	if model == "" {
		model = "auto"
	}
	return "当前账号不能使用模型 " + model + "，请联系管理员开通"
}

// Unlimited 表示不消耗生图次数：管理员与历史专用密钥。
func (i Identity) Unlimited() bool { return i.IsAdmin() || i.Legacy }

type AuthService struct {
	repo     *repository.Repository
	adminKey string
	// modelPolicy 按订阅等级返回可用模型，由 main 从配置注入；返回空表示不限制。
	modelPolicy func(plans []string) []string
	// policyReader / policyWriter 读写面板里保存的模型策略。
	policyReader func() ModelPolicy
	policyWriter func(ModelPolicy) (ModelPolicy, error)
	imageModel   string
	mu          sync.RWMutex
	keys        map[string]cachedKey
}

type cachedKey struct {
	item      repository.APIKey
	expiresAt time.Time
}

func NewAuthService(repo *repository.Repository, adminKey string) *AuthService {
	return &AuthService{repo: repo, adminKey: adminKey, keys: map[string]cachedKey{}}
}

// ModelPolicy 是面板展示用的按订阅等级模型配置。
type ModelPolicy struct {
	PlanModels map[string][]string `json:"plan_models"`
	Default    []string            `json:"default"`
}

// SetModelPolicyStore 注入模型策略的读写实现，与配置文件共用一份数据。
func (s *AuthService) SetModelPolicyStore(read func() ModelPolicy, write func(ModelPolicy) (ModelPolicy, error)) {
	s.policyReader, s.policyWriter = read, write
}

// ModelPolicy 返回当前的按订阅等级模型配置。
func (s *AuthService) ModelPolicy() ModelPolicy {
	if s.policyReader == nil {
		return ModelPolicy{PlanModels: map[string][]string{}, Default: []string{}}
	}
	policy := s.policyReader()
	if policy.PlanModels == nil {
		policy.PlanModels = map[string][]string{}
	}
	if policy.Default == nil {
		policy.Default = []string{}
	}
	return policy
}

// SaveModelPolicy 保存模型策略，鉴权时立即按新配置生效。
func (s *AuthService) SaveModelPolicy(planModels map[string][]string, fallback []string) (ModelPolicy, error) {
	if s.policyWriter == nil {
		return ModelPolicy{}, errors.New("模型策略暂不可用")
	}
	policy := ModelPolicy{PlanModels: planModels, Default: fallback}
	saved, err := s.policyWriter(policy)
	if err != nil {
		return ModelPolicy{}, err
	}
	return saved, nil
}

// ModelsForPlans 返回某组订阅等级可用的模型，供管理端展示。
func (s *AuthService) ModelsForPlans(plans []string) []string {
	if s.modelPolicy == nil {
		return nil
	}
	return s.modelPolicy(plans)
}

// SetModelPolicy 注入全局模型策略：按订阅等级返回可用模型，返回空表示不限制。
func (s *AuthService) SetModelPolicy(imageModel string, policy func(plans []string) []string) {
	s.imageModel = imageModel
	s.modelPolicy = policy
}

/* ---------- 口令与会话 ---------- */

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordIter, passwordKeyLength)
	if err != nil {
		return "", err
	}
	return "pbkdf2_sha256$" + strconv.Itoa(passwordIter) + "$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(key), nil
}

func checkPassword(stored string, password string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2_sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter <= 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, iter, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(key, expected) == 1
}

func sessionHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

func randomToken(prefix string) string {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return prefix + strings.ReplaceAll(uuid.NewString(), "-", "")
	}
	return prefix + hex.EncodeToString(buf)
}

// EnsureBootstrap 在没有管理员时创建初始管理员；用户名取 ADMIN_USERNAME，密码取 ADMIN_PASSWORD，
// 都没有时沿用旧的管理员密钥，仍然没有就生成随机密码并返回，由调用方打印到日志。
func (s *AuthService) EnsureBootstrap(ctx context.Context, username string, password string) (created bool, generated string, err error) {
	users, err := s.repo.Users(ctx)
	if err != nil {
		return false, "", err
	}
	for _, user := range users {
		if user.Role == "admin" {
			return false, "", nil
		}
	}
	if username == "" {
		username = "admin"
	}
	if password == "" {
		password = s.adminKey
	}
	if password == "" {
		password = randomToken("")
		generated = password
	}
	hash, err := hashPassword(password)
	if err != nil {
		return false, "", err
	}
	now := time.Now().UTC()
	item := repository.User{ID: newID(), Username: username, PasswordHash: hash, Role: "admin", Enabled: true, Credits: 0, Plan: "free,plus,team,pro", Route: "web,codex", CreatedAt: now, UpdatedAt: now}
	if err := s.repo.SaveUser(ctx, item); err != nil {
		return false, "", err
	}
	return true, generated, nil
}

func (s *AuthService) Login(ctx context.Context, username string, password string) (string, repository.User, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return "", repository.User{}, ErrUnauthorized
	}
	user, err := s.repo.UserByUsername(ctx, username)
	if errors.Is(err, repository.ErrNotFound) {
		return "", repository.User{}, ErrUnauthorized
	}
	if err != nil {
		return "", repository.User{}, err
	}
	if !checkPassword(user.PasswordHash, password) {
		return "", repository.User{}, ErrUnauthorized
	}
	if !user.Enabled {
		return "", repository.User{}, ErrDisabled
	}
	token := randomToken(sessionPrefix)
	now := time.Now().UTC()
	if err := s.repo.SaveSession(ctx, repository.Session{TokenHash: sessionHash(token), UserID: user.ID, CreatedAt: now, ExpiresAt: now.Add(sessionTTL)}); err != nil {
		return "", repository.User{}, err
	}
	user.LastLoginAt = &now
	if err := s.repo.SaveUser(ctx, user); err != nil {
		return "", repository.User{}, err
	}
	s.repo.DeleteExpiredSessions(ctx, now)
	return token, user, nil
}

func (s *AuthService) Logout(ctx context.Context, token string) error {
	if !strings.HasPrefix(token, sessionPrefix) {
		return nil
	}
	return s.repo.DeleteSession(ctx, sessionHash(token))
}

func (s *AuthService) Register(ctx context.Context, username string, password string) (string, repository.User, error) {
	username = strings.TrimSpace(username)
	if len([]rune(username)) < 2 || len([]rune(username)) > 32 {
		return "", repository.User{}, errors.New("用户名需要 2 到 32 个字符")
	}
	if len(password) < 6 {
		return "", repository.User{}, errors.New("密码至少需要 6 位")
	}
	exists, err := s.repo.UsernameExists(ctx, username, "")
	if err != nil {
		return "", repository.User{}, err
	}
	if exists {
		return "", repository.User{}, ErrUserExists
	}
	hash, err := hashPassword(password)
	if err != nil {
		return "", repository.User{}, err
	}
	now := time.Now().UTC()
	item := repository.User{ID: newID(), Username: username, PasswordHash: hash, Role: "user", Enabled: true, Credits: 0, Plan: "free", Route: "web", CreatedAt: now, UpdatedAt: now}
	if err := s.repo.SaveUser(ctx, item); err != nil {
		return "", repository.User{}, err
	}
	return s.Login(ctx, username, password)
}

/* ---------- 鉴权 ---------- */

func (s *AuthService) Authenticate(ctx context.Context, authorization string, touch bool) (Identity, error) {
	scheme, token, ok := strings.Cut(authorization, " ")
	if !ok || !strings.EqualFold(scheme, "bearer") || token == "" {
		return Identity{}, ErrUnauthorized
	}
	if s.adminKey != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.adminKey)) == 1 {
		return Identity{ID: "admin", Name: "管理员", Role: "admin", Plans: []string{"free", "plus", "team", "pro"}, Routes: []string{"web", "codex"}}, nil
	}
	if strings.HasPrefix(token, sessionPrefix) {
		user, err := s.repo.SessionUser(ctx, sessionHash(token), time.Now().UTC())
		if errors.Is(err, repository.ErrNotFound) {
			return Identity{}, ErrSessionExpired
		}
		if err != nil {
			return Identity{}, err
		}
		if !user.Enabled {
			return Identity{}, ErrDisabled
		}
		return s.userIdentity(user, ""), nil
	}
	item, err := s.apiKey(ctx, token)
	if errors.Is(err, repository.ErrNotFound) {
		return Identity{}, ErrUnauthorized
	}
	if err != nil {
		return Identity{}, err
	}
	if touch {
		if err := s.repo.TouchAPIKey(ctx, item.ID, time.Now().UTC()); err != nil {
			return Identity{}, err
		}
	}
	user, err := s.repo.UserByID(ctx, item.UserID)
	if errors.Is(err, repository.ErrNotFound) {
		// 兼容用户体系之前创建的专用密钥：没有归属账号，按不限次数处理
		return Identity{ID: item.ID, Name: item.Name, Role: item.Role, Plans: splitList(item.Plan), Routes: splitList(item.Route), APIKeyID: item.ID, Legacy: true}, nil
	}
	if err != nil {
		return Identity{}, err
	}
	if !user.Enabled {
		return Identity{}, ErrDisabled
	}
	return s.userIdentity(user, item.ID), nil
}

// userIdentity 把账号信息与全局模型策略合并成请求主体；管理员不套用策略。
func (s *AuthService) userIdentity(user repository.User, apiKeyID string) Identity {
	plans := splitList(user.Plan)
	identity := Identity{ID: user.ID, Name: user.Username, Role: user.Role, Plans: plans, Routes: splitList(user.Route), Credits: user.Credits, APIKeyID: apiKeyID}
	if user.Role != "admin" && s.modelPolicy != nil {
		identity.Models = s.modelPolicy(plans)
	}
	return identity
}

func splitList(value string) []string {
	result := []string{}
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			result = append(result, item)
		}
	}
	return result
}

func (s *AuthService) apiKey(ctx context.Context, key string) (repository.APIKey, error) {
	s.mu.RLock()
	cached, ok := s.keys[key]
	s.mu.RUnlock()
	if ok && time.Now().Before(cached.expiresAt) {
		return cached.item, nil
	}
	item, err := s.repo.APIKeyByValue(ctx, key)
	if err != nil {
		return item, err
	}
	s.mu.Lock()
	s.keys[key] = cachedKey{item: item, expiresAt: time.Now().Add(30 * time.Second)}
	s.mu.Unlock()
	return item, nil
}

func (s *AuthService) clearKeys() {
	s.mu.Lock()
	clear(s.keys)
	s.mu.Unlock()
}

// IdentityByUser 读取用户最新的额度与角色，用于扣次数后刷新上下文。
func (s *AuthService) IdentityByUser(ctx context.Context, userID string) (Identity, error) {
	user, err := s.repo.UserByID(ctx, userID)
	if err != nil {
		return Identity{}, err
	}
	return s.userIdentity(user, ""), nil
}

/* ---------- 用户 ---------- */

func (s *AuthService) User(ctx context.Context, id string) (repository.User, error) {
	return s.repo.UserByID(ctx, id)
}

func (s *AuthService) Users(ctx context.Context) ([]repository.User, error) {
	return s.repo.Users(ctx)
}

func (s *AuthService) CreateUser(ctx context.Context, username string, password string, role string, credits int, plan []string, route []string) (repository.User, error) {
	username = strings.TrimSpace(username)
	if len([]rune(username)) < 2 || len([]rune(username)) > 32 {
		return repository.User{}, errors.New("用户名需要 2 到 32 个字符")
	}
	if len(password) < 6 {
		return repository.User{}, errors.New("密码至少需要 6 位")
	}
	if role != "admin" && role != "user" {
		role = "user"
	}
	exists, err := s.repo.UsernameExists(ctx, username, "")
	if err != nil {
		return repository.User{}, err
	}
	if exists {
		return repository.User{}, ErrUserExists
	}
	hash, err := hashPassword(password)
	if err != nil {
		return repository.User{}, err
	}
	now := time.Now().UTC()
	item := repository.User{ID: newID(), Username: username, PasswordHash: hash, Role: role, Enabled: true, Credits: max(0, credits), Plan: joinList(plan, "free"), Route: joinList(route, "web"), CreatedAt: now, UpdatedAt: now}
	return item, s.repo.SaveUser(ctx, item)
}

func (s *AuthService) UpdateUser(ctx context.Context, id string, username *string, password *string, enabled *bool, role *string, credits *int, plan []string, route []string) (repository.User, error) {
	item, err := s.repo.UserByID(ctx, id)
	if err != nil {
		return repository.User{}, err
	}
	if username != nil {
		value := strings.TrimSpace(*username)
		if len([]rune(value)) < 2 || len([]rune(value)) > 32 {
			return repository.User{}, errors.New("用户名需要 2 到 32 个字符")
		}
		exists, err := s.repo.UsernameExists(ctx, value, id)
		if err != nil {
			return repository.User{}, err
		}
		if exists {
			return repository.User{}, ErrUserExists
		}
		item.Username = value
	}
	if password != nil && *password != "" {
		if len(*password) < 6 {
			return repository.User{}, errors.New("密码至少需要 6 位")
		}
		hash, err := hashPassword(*password)
		if err != nil {
			return repository.User{}, err
		}
		item.PasswordHash = hash
	}
	if enabled != nil {
		item.Enabled = *enabled
	}
	if role != nil && (*role == "admin" || *role == "user") {
		item.Role = *role
	}
	if credits != nil {
		item.Credits = max(0, *credits)
	}
	if len(plan) > 0 {
		item.Plan = joinList(plan, "free")
	}
	if len(route) > 0 {
		item.Route = joinList(route, "web")
	}
	item.UpdatedAt = time.Now().UTC()
	return item, s.repo.SaveUser(ctx, item)
}

func (s *AuthService) DeleteUser(ctx context.Context, id string) error {
	item, err := s.repo.UserByID(ctx, id)
	if err != nil {
		return err
	}
	if item.Role == "admin" {
		users, err := s.repo.Users(ctx)
		if err != nil {
			return err
		}
		admins := 0
		for _, user := range users {
			if user.Role == "admin" {
				admins++
			}
		}
		if admins <= 1 {
			return errors.New("至少需要保留一个管理员")
		}
	}
	return s.repo.DeleteUser(ctx, id)
}

func (s *AuthService) ChangePassword(ctx context.Context, id string, oldPassword string, newPassword string) error {
	item, err := s.repo.UserByID(ctx, id)
	if err != nil {
		return err
	}
	if !checkPassword(item.PasswordHash, oldPassword) {
		return errors.New("原密码不正确")
	}
	if len(newPassword) < 6 {
		return errors.New("新密码至少需要 6 位")
	}
	hash, err := hashPassword(newPassword)
	if err != nil {
		return err
	}
	item.PasswordHash, item.UpdatedAt = hash, time.Now().UTC()
	return s.repo.SaveUser(ctx, item)
}

/* ---------- API Key ---------- */

func (s *AuthService) APIKeys(ctx context.Context, userID string) ([]repository.APIKey, error) {
	return s.repo.APIKeysByUser(ctx, userID)
}

func (s *AuthService) CreateAPIKey(ctx context.Context, user repository.User, name string, key string) (repository.APIKey, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = user.Username
	}
	// 名称在同类角色内全局唯一：重名时依次加序号，避免同名密钥互相覆盖。
	base := name
	for suffix := 2; ; suffix++ {
		exists, err := s.repo.APIKeyNameExists(ctx, name, user.Role, "")
		if err != nil {
			return repository.APIKey{}, err
		}
		if !exists {
			break
		}
		name = base + " " + strconv.Itoa(suffix)
	}
	if key == "" {
		key = randomToken("sk-")
	}
	if s.adminKey != "" && key == s.adminKey {
		return repository.APIKey{}, errors.New("这个密钥和管理员密钥冲突了，请换一个新的密钥")
	}
	used, err := s.repo.APIKeyExists(ctx, key, "")
	if err != nil {
		return repository.APIKey{}, err
	}
	if used {
		return repository.APIKey{}, errors.New("这个密钥已经存在，请换一个新的密钥")
	}
	now := time.Now().UTC()
	item := repository.APIKey{ID: newID(), UserID: user.ID, Name: name, Role: user.Role, Key: key, Plan: user.Plan, Route: user.Route, Enabled: true, CreatedAt: now}
	return item, s.repo.SaveAPIKey(ctx, item)
}

func (s *AuthService) UpdateAPIKey(ctx context.Context, user repository.User, id string, name *string, enabled *bool) (repository.APIKey, error) {
	item, err := s.repo.APIKeyByID(ctx, id)
	if err != nil {
		return repository.APIKey{}, err
	}
	if item.UserID != user.ID {
		return repository.APIKey{}, repository.ErrNotFound
	}
	if name != nil && strings.TrimSpace(*name) != "" {
		value := strings.TrimSpace(*name)
		exists, err := s.repo.APIKeyNameExists(ctx, value, item.Role, item.ID)
		if err != nil {
			return repository.APIKey{}, err
		}
		if exists {
			return repository.APIKey{}, errors.New("这个名称已经被其他密钥占用了")
		}
		item.Name = value
	}
	if enabled != nil {
		item.Enabled = *enabled
	}
	item.Plan, item.Route, item.Role = user.Plan, user.Route, user.Role
	err = s.repo.SaveAPIKey(ctx, item)
	s.clearKeys()
	return item, err
}

func (s *AuthService) DeleteAPIKey(ctx context.Context, user repository.User, id string) error {
	item, err := s.repo.APIKeyByID(ctx, id)
	if err != nil {
		return err
	}
	if item.UserID != user.ID {
		return repository.ErrNotFound
	}
	err = s.repo.DeleteAPIKey(ctx, id)
	s.clearKeys()
	return err
}

/* ---------- 兑换码 ---------- */

func (s *AuthService) RedeemCodes(ctx context.Context) ([]repository.RedeemCode, error) {
	return s.repo.RedeemCodes(ctx)
}

func (s *AuthService) CreateRedeemCode(ctx context.Context, code string, credits int, maxUses int, note string, expiresAt *time.Time) (repository.RedeemCode, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "" {
		code = randomRedeemCode()
	}
	if credits <= 0 {
		return repository.RedeemCode{}, errors.New("生图次数需要大于 0")
	}
	if maxUses <= 0 {
		maxUses = 1
	}
	exists, err := s.repo.RedeemCodeExists(ctx, code)
	if err != nil {
		return repository.RedeemCode{}, err
	}
	if exists {
		return repository.RedeemCode{}, errors.New("这个兑换码已经存在")
	}
	item := repository.RedeemCode{ID: newID(), Code: code, Credits: credits, MaxUses: maxUses, Enabled: true, Note: strings.TrimSpace(note), CreatedAt: time.Now().UTC(), ExpiresAt: expiresAt}
	return item, s.repo.SaveRedeemCode(ctx, item)
}

func (s *AuthService) UpdateRedeemCode(ctx context.Context, id string, enabled *bool, maxUses *int, note *string, credits *int) (repository.RedeemCode, error) {
	item, err := s.repo.RedeemCodeByID(ctx, id)
	if err != nil {
		return repository.RedeemCode{}, err
	}
	if enabled != nil {
		item.Enabled = *enabled
	}
	if maxUses != nil && *maxUses >= item.UsedCount {
		item.MaxUses = *maxUses
	}
	if note != nil {
		item.Note = strings.TrimSpace(*note)
	}
	if credits != nil && *credits > 0 {
		item.Credits = *credits
	}
	return item, s.repo.SaveRedeemCode(ctx, item)
}

func (s *AuthService) DeleteRedeemCode(ctx context.Context, id string) error {
	return s.repo.DeleteRedeemCode(ctx, id)
}

func (s *AuthService) RedeemRecords(ctx context.Context, userID string) ([]repository.RedeemRecord, error) {
	return s.repo.RedeemRecords(ctx, userID, 100)
}

// Redeem 兑换成功后返回用户最新次数，便于前端立即刷新。
func (s *AuthService) Redeem(ctx context.Context, userID string, code string) (int, error) {
	user, err := s.repo.UserByID(ctx, userID)
	if err != nil {
		return 0, err
	}
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "" {
		return user.Credits, errors.New("请输入兑换码")
	}
	_, err = s.repo.Redeem(ctx, code, user, time.Now().UTC())
	if errors.Is(err, repository.ErrNotFound) {
		return user.Credits, errors.New("兑换码不存在")
	}
	if err != nil {
		return user.Credits, err
	}
	updated, err := s.repo.UserByID(ctx, userID)
	if err != nil {
		return user.Credits, err
	}
	return updated.Credits, nil
}

// ConsumeCredits 扣减生图次数；管理员不扣减。返回扣减后的剩余次数。
func (s *AuthService) ConsumeCredits(ctx context.Context, identity Identity, amount int) (int, error) {
	if identity.Unlimited() || amount <= 0 {
		return identity.Credits, nil
	}
	ok, err := s.repo.ConsumeCredits(ctx, identity.ID, amount)
	if err != nil {
		return identity.Credits, err
	}
	if !ok {
		return identity.Credits, ErrNotEnoughCredit
	}
	user, err := s.repo.UserByID(ctx, identity.ID)
	if err != nil {
		return identity.Credits, err
	}
	return user.Credits, nil
}

func (s *AuthService) RefundCredits(ctx context.Context, identity Identity, amount int) {
	if identity.Unlimited() || amount <= 0 {
		return
	}
	s.repo.AddCredits(ctx, identity.ID, amount)
}

func newID() string { return strings.ReplaceAll(uuid.NewString(), "-", "") }

func joinList(values []string, fallback string) string {
	cleaned := []string{}
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			cleaned = append(cleaned, value)
		}
	}
	if len(cleaned) == 0 {
		return fallback
	}
	return strings.Join(cleaned, ",")
}

func randomRedeemCode() string {
	buf := make([]byte, 8)
	rand.Read(buf)
	return "G2A-" + strings.ToUpper(hex.EncodeToString(buf))
}
