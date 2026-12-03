package repository

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
)

type Session struct {
	TokenHash string    `gorm:"type:varchar(64);primaryKey"`
	UserID    string    `gorm:"type:varchar(32);not null;index"`
	CreatedAt time.Time `gorm:"not null"`
	ExpiresAt time.Time `gorm:"not null;index"`
}

func (Session) TableName() string { return "sessions" }

func (r *Repository) SaveSession(ctx context.Context, item Session) error {
	return r.db.WithContext(ctx).Save(&item).Error
}

func (r *Repository) SessionUser(ctx context.Context, tokenHash string, now time.Time) (User, error) {
	var session Session
	if err := r.db.WithContext(ctx).Where("token_hash = ? AND expires_at > ?", tokenHash, now).First(&session).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return User{}, ErrNotFound
		}
		return User{}, err
	}
	return r.UserByID(ctx, session.UserID)
}

func (r *Repository) DeleteSession(ctx context.Context, tokenHash string) error {
	return r.db.WithContext(ctx).Delete(&Session{}, "token_hash = ?", tokenHash).Error
}

func (r *Repository) DeleteExpiredSessions(ctx context.Context, now time.Time) error {
	return r.db.WithContext(ctx).Delete(&Session{}, "expires_at <= ?", now).Error
}
