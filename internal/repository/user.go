package repository

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
)

type User struct {
	ID           string `gorm:"type:varchar(32);primaryKey"`
	Username     string `gorm:"type:varchar(64);not null;uniqueIndex"`
	PasswordHash string `gorm:"type:varchar(255);not null"`
	Role         string `gorm:"type:varchar(16);not null;default:user"`
	Enabled      bool   `gorm:"not null;default:true"`
	Credits      int    `gorm:"not null;default:0"`
	Plan         string `gorm:"type:varchar(32);not null;default:free"`
	Route        string `gorm:"type:varchar(32);not null;default:web"`
	// Models 为可使用的模型白名单，逗号分隔；空字符串表示不限制（管理员默认）。
	Models      string    `gorm:"type:text;not null;default:''"`
	CreatedAt   time.Time `gorm:"not null"`
	UpdatedAt   time.Time `gorm:"not null"`
	LastLoginAt *time.Time
}

func (User) TableName() string { return "users" }

func (r *Repository) UserByID(ctx context.Context, id string) (User, error) {
	var item User
	if err := r.db.WithContext(ctx).Where("id = ?", id).First(&item).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return User{}, ErrNotFound
		}
		return User{}, err
	}
	return item, nil
}

func (r *Repository) UserByUsername(ctx context.Context, username string) (User, error) {
	var item User
	if err := r.db.WithContext(ctx).Where("username = ?", username).First(&item).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return User{}, ErrNotFound
		}
		return User{}, err
	}
	return item, nil
}

func (r *Repository) Users(ctx context.Context) ([]User, error) {
	var items []User
	err := r.db.WithContext(ctx).Order("created_at").Find(&items).Error
	return items, err
}

func (r *Repository) UsernameExists(ctx context.Context, username string, excludeID string) (bool, error) {
	db := r.db.WithContext(ctx).Model(&User{}).Where("username = ?", username)
	if excludeID != "" {
		db = db.Where("id <> ?", excludeID)
	}
	var count int64
	err := db.Count(&count).Error
	return count > 0, err
}

func (r *Repository) SaveUser(ctx context.Context, item User) error {
	return r.db.WithContext(ctx).Save(&item).Error
}

func (r *Repository) DeleteUser(ctx context.Context, id string) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Delete(&User{}, "id = ?", id).Error; err != nil {
			return err
		}
		if err := tx.Delete(&Session{}, "user_id = ?", id).Error; err != nil {
			return err
		}
		return tx.Delete(&APIKey{}, "user_id = ?", id).Error
	})
}

// ConsumeCredits 原子扣减生图次数，次数不足时返回 false 且不做任何修改。
func (r *Repository) ConsumeCredits(ctx context.Context, id string, amount int) (bool, error) {
	if amount <= 0 {
		return true, nil
	}
	result := r.db.WithContext(ctx).Model(&User{}).Where("id = ? AND credits >= ?", id, amount).Update("credits", gorm.Expr("credits - ?", amount))
	if result.Error != nil {
		return false, result.Error
	}
	return result.RowsAffected > 0, nil
}

func (r *Repository) AddCredits(ctx context.Context, id string, amount int) error {
	return r.db.WithContext(ctx).Model(&User{}).Where("id = ?", id).Update("credits", gorm.Expr("credits + ?", amount)).Error
}
