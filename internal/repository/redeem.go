package repository

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
)

// RedeemCode 兑换码：一次兑换增加固定生图次数，可限制兑换次数与有效期。
type RedeemCode struct {
	ID        string    `gorm:"type:varchar(32);primaryKey"`
	Code      string    `gorm:"type:varchar(64);not null;uniqueIndex"`
	Credits   int       `gorm:"not null;default:0"`
	MaxUses   int       `gorm:"not null;default:1"`
	UsedCount int       `gorm:"not null;default:0"`
	Enabled   bool      `gorm:"not null;default:true"`
	Note      string    `gorm:"type:varchar(255);not null;default:''"`
	CreatedAt time.Time `gorm:"not null"`
	ExpiresAt *time.Time
}

func (RedeemCode) TableName() string { return "redeem_codes" }

type RedeemRecord struct {
	ID        int64     `gorm:"primaryKey"`
	CodeID    string    `gorm:"type:varchar(32);not null;index"`
	Code      string    `gorm:"type:varchar(64);not null;index"`
	UserID    string    `gorm:"type:varchar(32);not null;index"`
	Username  string    `gorm:"type:varchar(64);not null"`
	Credits   int       `gorm:"not null"`
	CreatedAt time.Time `gorm:"not null;index"`
}

func (RedeemRecord) TableName() string { return "redeem_records" }

func (r *Repository) RedeemCodes(ctx context.Context) ([]RedeemCode, error) {
	var items []RedeemCode
	err := r.db.WithContext(ctx).Order("created_at DESC").Find(&items).Error
	return items, err
}

func (r *Repository) RedeemCodeByID(ctx context.Context, id string) (RedeemCode, error) {
	var item RedeemCode
	if err := r.db.WithContext(ctx).Where("id = ?", id).First(&item).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return RedeemCode{}, ErrNotFound
		}
		return RedeemCode{}, err
	}
	return item, nil
}

func (r *Repository) RedeemCodeExists(ctx context.Context, code string) (bool, error) {
	var count int64
	err := r.db.WithContext(ctx).Model(&RedeemCode{}).Where("code = ?", code).Count(&count).Error
	return count > 0, err
}

func (r *Repository) SaveRedeemCode(ctx context.Context, item RedeemCode) error {
	return r.db.WithContext(ctx).Save(&item).Error
}

func (r *Repository) DeleteRedeemCode(ctx context.Context, id string) error {
	return r.db.WithContext(ctx).Delete(&RedeemCode{}, "id = ?", id).Error
}

func (r *Repository) RedeemRecords(ctx context.Context, userID string, limit int) ([]RedeemRecord, error) {
	db := r.db.WithContext(ctx).Model(&RedeemRecord{})
	if userID != "" {
		db = db.Where("user_id = ?", userID)
	}
	if limit <= 0 {
		limit = 50
	}
	var items []RedeemRecord
	err := db.Order("created_at DESC").Limit(limit).Find(&items).Error
	return items, err
}

// Redeem 在同一事务内校验兑换码并给用户加次数，避免并发下超发。
func (r *Repository) Redeem(ctx context.Context, code string, user User, now time.Time) (RedeemCode, error) {
	var used RedeemCode
	err := r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var item RedeemCode
		if err := tx.Where("UPPER(code) = ?", code).First(&item).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			return err
		}
		used = item
		claim := tx.Model(&RedeemCode{}).Where("id = ? AND enabled = ? AND used_count < max_uses", item.ID, true)
		if item.ExpiresAt != nil {
			claim = claim.Where("expires_at IS NULL OR expires_at > ?", now)
		}
		result := claim.Update("used_count", gorm.Expr("used_count + 1"))
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return ErrRedeemUnavailable
		}
		if err := tx.Model(&User{}).Where("id = ?", user.ID).Update("credits", gorm.Expr("credits + ?", item.Credits)).Error; err != nil {
			return err
		}
		return tx.Create(&RedeemRecord{CodeID: item.ID, Code: item.Code, UserID: user.ID, Username: user.Username, Credits: item.Credits, CreatedAt: now}).Error
	})
	return used, err
}

var ErrRedeemUnavailable = errors.New("兑换码已用完或已过期")
