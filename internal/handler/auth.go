package handler

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/basketikun/chatgpt2api/internal/repository"
	"github.com/basketikun/chatgpt2api/internal/service"
	"github.com/gin-gonic/gin"
)

type AuthHandler struct {
	service *service.AuthService
	version string
	config  service.RegistrationPolicy
}

func NewAuthHandler(auth *service.AuthService, version string) *AuthHandler {
	return &AuthHandler{service: auth, version: version, config: service.RegistrationPolicy{AllowRegister: true}}
}

func (h *AuthHandler) SetRegistration(policy service.RegistrationPolicy) { h.config = policy }

func (h *AuthHandler) RegisterPublic(router *gin.Engine) {
	router.GET("/auth/config", h.publicConfig)
	router.POST("/auth/login", h.login)
	router.POST("/auth/register", h.register)
}

func (h *AuthHandler) RegisterRoutes(router *gin.RouterGroup) {
	router.POST("/auth/logout", h.logout)
	router.GET("/auth/me", h.me)
	router.POST("/auth/password", h.password)
	router.GET("/auth/keys", h.listKeys)
	router.POST("/auth/keys", h.createKey)
	router.POST("/auth/keys/:keyID", h.updateKey)
	router.DELETE("/auth/keys/:keyID", h.deleteKey)
	router.POST("/auth/redeem", h.redeem)
	router.GET("/auth/redeem/records", h.redeemRecords)
}

func (h *AuthHandler) RegisterAdminRoutes(router *gin.RouterGroup) {
	router.GET("/users", h.listUsers)
	router.GET("/model-policy", h.modelPolicy)
	router.POST("/model-policy", h.saveModelPolicy)
	router.POST("/users", h.createUser)
	router.POST("/users/:userID", h.updateUser)
	router.DELETE("/users/:userID", h.deleteUser)
	router.GET("/redeem-codes", h.listCodes)
	router.POST("/redeem-codes", h.createCode)
	router.POST("/redeem-codes/:codeID", h.updateCode)
	router.DELETE("/redeem-codes/:codeID", h.deleteCode)
	router.GET("/redeem-records", h.allRecords)
}

func (h *AuthHandler) publicConfig(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"allow_register": h.config.AllowRegister, "version": h.version})
}

func (h *AuthHandler) login(c *gin.Context) {
	var body LoginRequest
	if err := c.ShouldBindJSON(&body); err != nil {
		writeError(c, http.StatusBadRequest, errors.New("请输入用户名和密码"))
		return
	}
	token, user, err := h.service.Login(c.Request.Context(), body.Username, body.Password)
	if err != nil {
		writeError(c, http.StatusUnauthorized, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "version": h.version, "token": token, "user": toUserResponse(user)})
}

func (h *AuthHandler) register(c *gin.Context) {
	if !h.config.AllowRegister {
		writeError(c, http.StatusForbidden, errors.New("当前站点未开放注册"))
		return
	}
	var body LoginRequest
	if err := c.ShouldBindJSON(&body); err != nil {
		writeError(c, http.StatusBadRequest, errors.New("请输入用户名和密码"))
		return
	}
	token, user, err := h.service.Register(c.Request.Context(), body.Username, body.Password)
	if err != nil {
		writeError(c, http.StatusBadRequest, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "version": h.version, "token": token, "user": toUserResponse(user)})
}

func (h *AuthHandler) logout(c *gin.Context) {
	writeResult(c, gin.H{"ok": true}, h.service.Logout(c.Request.Context(), bearerToken(c.GetHeader("Authorization"))))
}

func (h *AuthHandler) me(c *gin.Context) {
	user, err := h.service.User(c.Request.Context(), identity(c).ID)
	if errors.Is(err, repository.ErrNotFound) {
		writeError(c, http.StatusNotFound, errors.New("账号不存在"))
		return
	}
	if err != nil {
		writeError(c, http.StatusInternalServerError, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": toUserResponse(user)})
}

func (h *AuthHandler) password(c *gin.Context) {
	var body ChangePasswordRequest
	if err := c.ShouldBindJSON(&body); err != nil {
		writeError(c, http.StatusBadRequest, errors.New("请输入原密码和新密码"))
		return
	}
	writeResult(c, gin.H{"ok": true}, h.service.ChangePassword(c.Request.Context(), identity(c).ID, body.OldPassword, body.NewPassword))
}

/* ---------- 用户自建 API Key ---------- */

func (h *AuthHandler) listKeys(c *gin.Context) {
	items, err := h.service.APIKeys(c.Request.Context(), identity(c).ID)
	writeResult(c, gin.H{"items": toAPIKeyResponses(items)}, err)
}

func (h *AuthHandler) createKey(c *gin.Context) {
	var body CreateAPIKeyRequest
	if err := c.ShouldBindJSON(&body); err != nil {
		writeError(c, http.StatusBadRequest, errors.New("请填写密钥名称"))
		return
	}
	user, err := h.service.User(c.Request.Context(), identity(c).ID)
	if err != nil {
		writeError(c, http.StatusInternalServerError, err)
		return
	}
	item, err := h.service.CreateAPIKey(c.Request.Context(), user, body.Name, body.Key)
	if err != nil {
		writeError(c, http.StatusBadRequest, err)
		return
	}
	items, err := h.service.APIKeys(c.Request.Context(), user.ID)
	writeResult(c, gin.H{"item": toAPIKeyResponse(item), "items": toAPIKeyResponses(items)}, err)
}

func (h *AuthHandler) updateKey(c *gin.Context) {
	var body UpdateAPIKeyRequest
	if err := c.ShouldBindJSON(&body); err != nil || body.Name == nil && body.Enabled == nil {
		writeError(c, http.StatusBadRequest, errors.New("还没有检测到改动，请修改后再保存"))
		return
	}
	user, err := h.service.User(c.Request.Context(), identity(c).ID)
	if err != nil {
		writeError(c, http.StatusInternalServerError, err)
		return
	}
	item, err := h.service.UpdateAPIKey(c.Request.Context(), user, c.Param("keyID"), body.Name, body.Enabled)
	if errors.Is(err, repository.ErrNotFound) {
		writeError(c, http.StatusNotFound, errors.New("这条密钥不存在，可能已经被删除"))
		return
	}
	if err != nil {
		writeError(c, http.StatusBadRequest, err)
		return
	}
	items, err := h.service.APIKeys(c.Request.Context(), user.ID)
	writeResult(c, gin.H{"item": toAPIKeyResponse(item), "items": toAPIKeyResponses(items)}, err)
}

func (h *AuthHandler) deleteKey(c *gin.Context) {
	user, err := h.service.User(c.Request.Context(), identity(c).ID)
	if err != nil {
		writeError(c, http.StatusInternalServerError, err)
		return
	}
	err = h.service.DeleteAPIKey(c.Request.Context(), user, c.Param("keyID"))
	if errors.Is(err, repository.ErrNotFound) {
		writeError(c, http.StatusNotFound, errors.New("这条密钥不存在，可能已经被删除"))
		return
	}
	items, listErr := h.service.APIKeys(c.Request.Context(), user.ID)
	if err == nil {
		err = listErr
	}
	writeResult(c, gin.H{"items": toAPIKeyResponses(items)}, err)
}

/* ---------- 兑换 ---------- */

func (h *AuthHandler) redeem(c *gin.Context) {
	var body RedeemRequest
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Code) == "" {
		writeError(c, http.StatusBadRequest, errors.New("请输入兑换码"))
		return
	}
	credits, err := h.service.Redeem(c.Request.Context(), identity(c).ID, body.Code)
	if err != nil {
		writeError(c, http.StatusBadRequest, err)
		return
	}
	user, _ := h.service.User(c.Request.Context(), identity(c).ID)
	c.JSON(http.StatusOK, gin.H{"credits": credits, "user": toUserResponse(user)})
}

func (h *AuthHandler) redeemRecords(c *gin.Context) {
	items, err := h.service.RedeemRecords(c.Request.Context(), identity(c).ID)
	writeResult(c, gin.H{"items": toRedeemRecordResponses(items)}, err)
}

func (h *AuthHandler) allRecords(c *gin.Context) {
	items, err := h.service.RedeemRecords(c.Request.Context(), "")
	writeResult(c, gin.H{"items": toRedeemRecordResponses(items)}, err)
}

/* ---------- 管理员：用户 ---------- */

func (h *AuthHandler) listUsers(c *gin.Context) {
	items, err := h.service.Users(c.Request.Context())
	result := make([]UserResponse, 0, len(items))
	for _, item := range items {
		result = append(result, h.userResponse(item))
	}
	writeResult(c, gin.H{"items": result}, err)
}

// userResponse 附带按订阅等级解析出的可用模型，便于页面直接展示。
func (h *AuthHandler) userResponse(item repository.User) UserResponse {
	response := toUserResponse(item)
	if item.Role != "admin" {
		response.Models = h.service.ModelsForPlans(splitList(item.Plan))
	}
	return response
}

func (h *AuthHandler) modelPolicy(c *gin.Context) {
	writeResult(c, gin.H{"policy": h.service.ModelPolicy()}, nil)
}

func (h *AuthHandler) saveModelPolicy(c *gin.Context) {
	var body ModelPolicyRequest
	if err := c.ShouldBindJSON(&body); err != nil {
		writeError(c, http.StatusBadRequest, errors.New("请求体不是合法的 JSON"))
		return
	}
	policy, err := h.service.SaveModelPolicy(body.PlanModels, body.Default)
	if err != nil {
		writeError(c, http.StatusBadRequest, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": policy})
}

func (h *AuthHandler) createUser(c *gin.Context) {
	var body CreateUserRequest
	if err := c.ShouldBindJSON(&body); err != nil {
		writeError(c, http.StatusBadRequest, errors.New("请输入用户名和密码"))
		return
	}
	item, err := h.service.CreateUser(c.Request.Context(), body.Username, body.Password, body.Role, body.Credits, body.Plan, body.Route)
	if err != nil {
		writeError(c, http.StatusBadRequest, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"item": h.userResponse(item)})
}

func (h *AuthHandler) updateUser(c *gin.Context) {
	var body UpdateUserRequest
	if err := c.ShouldBindJSON(&body); err != nil {
		writeError(c, http.StatusBadRequest, errors.New("还没有检测到改动，请修改后再保存"))
		return
	}
	item, err := h.service.UpdateUser(c.Request.Context(), c.Param("userID"), body.Username, body.Password, body.Enabled, body.Role, body.Credits, body.Plan, body.Route)
	if errors.Is(err, repository.ErrNotFound) {
		writeError(c, http.StatusNotFound, errors.New("这个用户不存在，可能已经被删除"))
		return
	}
	if err != nil {
		writeError(c, http.StatusBadRequest, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"item": h.userResponse(item)})
}

func (h *AuthHandler) deleteUser(c *gin.Context) {
	err := h.service.DeleteUser(c.Request.Context(), c.Param("userID"))
	if errors.Is(err, repository.ErrNotFound) {
		writeError(c, http.StatusNotFound, errors.New("这个用户不存在，可能已经被删除"))
		return
	}
	writeResult(c, gin.H{"ok": true}, err)
}

/* ---------- 管理员：兑换码 ---------- */

func (h *AuthHandler) listCodes(c *gin.Context) {
	items, err := h.service.RedeemCodes(c.Request.Context())
	result := make([]RedeemCodeResponse, 0, len(items))
	for _, item := range items {
		result = append(result, toRedeemCodeResponse(item))
	}
	writeResult(c, gin.H{"items": result}, err)
}

func (h *AuthHandler) createCode(c *gin.Context) {
	var body CreateRedeemCodeRequest
	if err := c.ShouldBindJSON(&body); err != nil {
		writeError(c, http.StatusBadRequest, errors.New("请填写生图次数"))
		return
	}
	item, err := h.service.CreateRedeemCode(c.Request.Context(), body.Code, body.Credits, body.MaxUses, body.Note, body.ExpiresAt)
	if err != nil {
		writeError(c, http.StatusBadRequest, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"item": toRedeemCodeResponse(item)})
}

func (h *AuthHandler) updateCode(c *gin.Context) {
	var body UpdateRedeemCodeRequest
	if err := c.ShouldBindJSON(&body); err != nil {
		writeError(c, http.StatusBadRequest, errors.New("还没有检测到改动，请修改后再保存"))
		return
	}
	item, err := h.service.UpdateRedeemCode(c.Request.Context(), c.Param("codeID"), body.Enabled, body.MaxUses, body.Note, body.Credits)
	if errors.Is(err, repository.ErrNotFound) {
		writeError(c, http.StatusNotFound, errors.New("这个兑换码不存在，可能已经被删除"))
		return
	}
	if err != nil {
		writeError(c, http.StatusBadRequest, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"item": toRedeemCodeResponse(item)})
}

func (h *AuthHandler) deleteCode(c *gin.Context) {
	err := h.service.DeleteRedeemCode(c.Request.Context(), c.Param("codeID"))
	if errors.Is(err, repository.ErrNotFound) {
		writeError(c, http.StatusNotFound, errors.New("这个兑换码不存在，可能已经被删除"))
		return
	}
	writeResult(c, gin.H{"ok": true}, err)
}

/* ---------- 响应与请求体 ---------- */

func bearerToken(authorization string) string {
	_, token, _ := strings.Cut(authorization, " ")
	return token
}

func toUserResponse(item repository.User) UserResponse {
	return UserResponse{ID: item.ID, Username: item.Username, Role: item.Role, Enabled: item.Enabled, Credits: item.Credits, Plan: splitList(item.Plan), Route: splitList(item.Route), CreatedAt: item.CreatedAt, LastLoginAt: item.LastLoginAt}
}

func toAPIKeyResponse(item repository.APIKey) APIKeyResponse {
	return APIKeyResponse{ID: item.ID, UserID: item.UserID, Name: item.Name, Role: item.Role, Key: item.Key, Plan: splitList(item.Plan), Route: splitList(item.Route), Enabled: item.Enabled, CreatedAt: item.CreatedAt, LastUsedAt: item.LastUsedAt}
}

func toAPIKeyResponses(items []repository.APIKey) []APIKeyResponse {
	result := make([]APIKeyResponse, 0, len(items))
	for _, item := range items {
		result = append(result, toAPIKeyResponse(item))
	}
	return result
}

func toRedeemCodeResponse(item repository.RedeemCode) RedeemCodeResponse {
	return RedeemCodeResponse{ID: item.ID, Code: item.Code, Credits: item.Credits, MaxUses: item.MaxUses, UsedCount: item.UsedCount, Enabled: item.Enabled, Note: item.Note, CreatedAt: item.CreatedAt, ExpiresAt: item.ExpiresAt}
}

func toRedeemRecordResponses(items []repository.RedeemRecord) []RedeemRecordResponse {
	result := make([]RedeemRecordResponse, 0, len(items))
	for _, item := range items {
		result = append(result, RedeemRecordResponse{ID: item.ID, Code: item.Code, UserID: item.UserID, Username: item.Username, Credits: item.Credits, CreatedAt: item.CreatedAt})
	}
	return result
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

type LoginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type ChangePasswordRequest struct {
	OldPassword string `json:"old_password" binding:"required"`
	NewPassword string `json:"new_password" binding:"required"`
}

type RedeemRequest struct {
	Code string `json:"code" binding:"required"`
}

type CreateAPIKeyRequest struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

type UpdateAPIKeyRequest struct {
	Name    *string `json:"name"`
	Enabled *bool   `json:"enabled"`
}

type CreateUserRequest struct {
	Username string   `json:"username" binding:"required"`
	Password string   `json:"password" binding:"required"`
	Role     string   `json:"role"`
	Credits  int      `json:"credits"`
	Plan     []string `json:"plan"`
	Route    []string `json:"route"`
}

type UpdateUserRequest struct {
	Username *string  `json:"username"`
	Password *string  `json:"password"`
	Enabled  *bool    `json:"enabled"`
	Role     *string  `json:"role"`
	Credits  *int     `json:"credits"`
	Plan     []string `json:"plan"`
	Route    []string `json:"route"`
}

type ModelPolicyRequest struct {
	PlanModels map[string][]string `json:"plan_models"`
	Default    []string            `json:"default"`
}

type CreateRedeemCodeRequest struct {
	Code      string     `json:"code"`
	Credits   int        `json:"credits" binding:"required"`
	MaxUses   int        `json:"max_uses"`
	Note      string     `json:"note"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type UpdateRedeemCodeRequest struct {
	Enabled *bool   `json:"enabled"`
	MaxUses *int    `json:"max_uses"`
	Note    *string `json:"note"`
	Credits *int    `json:"credits"`
}

type UserResponse struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	Role        string     `json:"role"`
	Enabled     bool       `json:"enabled"`
	Credits     int        `json:"credits"`
	Plan        []string   `json:"plan"`
	Route       []string   `json:"route"`
	Models      []string   `json:"models"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at"`
}

type APIKeyResponse struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	Key        string     `json:"key"`
	Plan       []string   `json:"plan"`
	Route      []string   `json:"route"`
	Enabled    bool       `json:"enabled"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

type RedeemCodeResponse struct {
	ID        string     `json:"id"`
	Code      string     `json:"code"`
	Credits   int        `json:"credits"`
	MaxUses   int        `json:"max_uses"`
	UsedCount int        `json:"used_count"`
	Enabled   bool       `json:"enabled"`
	Note      string     `json:"note"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type RedeemRecordResponse struct {
	ID        int64     `json:"id"`
	Code      string    `json:"code"`
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	Credits   int       `json:"credits"`
	CreatedAt time.Time `json:"created_at"`
}
