package waf_service

import (
	"SamWaf/common/uuid"
	"SamWaf/customtype"
	"SamWaf/enums"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/utils"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	ErrSessionInvalid = errors.New("管理会话已失效")
	ErrSessionBackend = errors.New("会话存储暂时不可用")
	accountSessionMu  sync.Mutex
)

func accountSessionScope(db *gorm.DB) *gorm.DB {
	return db.Where("tenant_id = ? AND user_code = ?", global.GWAF_TENANT_ID, global.GWAF_USER_CODE)
}

func sessionDBError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %v", ErrSessionBackend, err)
}

func (receiver *WafAccountService) GetLoginAccount(login string) (model.Account, error) {
	var account model.Account
	err := accountSessionScope(global.GWAF_LOCAL_DB).Where("login_account = ?", login).First(&account).Error
	return account, err
}

// ValidateSession 在单次关联查询中核对持久会话与当前账号，兼顾实时一致性与低配库往返开销。
func (receiver *WafTokenInfoService) ValidateSession(cached model.TokenInfo, accessToken string) (model.Account, error) {
	var account model.Account
	if cached.Id == "" || cached.LoginAccount == "" || cached.AccessToken != accessToken || cached.Tenant_ID != global.GWAF_TENANT_ID || cached.USER_CODE != global.GWAF_USER_CODE {
		return account, ErrSessionInvalid
	}
	type sessionAccountRow struct {
		SessionAccessToken string
		AccountID          string
		LoginAccount       string
		Role               string
		Status             int
		NeedChangePassword int
		PwdUpdateTime      string
	}
	var rows []sessionAccountRow
	// 通过子查询重命名 accounts 的租户列，既走标准 gorm:query 链路（保持租户插件与测试回调一致），
	// 又避免租户插件注入的未限定 tenant_id/user_code 在 JOIN 中触发列歧义，同时保持单次往返。
	err := global.GWAF_LOCAL_DB.Table("token_infos").
		Select("token_infos.access_token AS session_access_token, a.id AS account_id, a.login_account AS login_account, a.role AS role, a.status AS status, a.need_change_password AS need_change_password, a.pwd_update_time AS pwd_update_time").
		Joins("INNER JOIN (SELECT id, tenant_id AS a_tenant_id, user_code AS a_user_code, login_account, role, status, need_change_password, pwd_update_time FROM accounts) AS a ON a.a_tenant_id = token_infos.tenant_id AND a.a_user_code = token_infos.user_code AND a.login_account = token_infos.login_account").
		Where("token_infos.tenant_id = ? AND token_infos.user_code = ? AND token_infos.login_account = ? AND token_infos.id = ?",
			global.GWAF_TENANT_ID, global.GWAF_USER_CODE, cached.LoginAccount, cached.Id).
		Limit(1).
		Find(&rows).Error
	if err != nil {
		return account, sessionDBError(err)
	}
	if len(rows) == 0 {
		return account, ErrSessionInvalid
	}
	row := rows[0]
	if row.SessionAccessToken == "" || subtle.ConstantTimeCompare([]byte(row.SessionAccessToken), []byte(accessToken)) != 1 {
		return account, ErrSessionInvalid
	}
	account = model.Account{
		BaseOrm: baseorm.BaseOrm{
			Id:        row.AccountID,
			Tenant_ID: global.GWAF_TENANT_ID,
			USER_CODE: global.GWAF_USER_CODE,
		},
		LoginAccount:       row.LoginAccount,
		Role:               row.Role,
		Status:             row.Status,
		NeedChangePassword: row.NeedChangePassword,
		PwdUpdateTime:      row.PwdUpdateTime,
	}
	// 角色按归一值判断：仅语义等价的写法变化不改变既有权限，保留会话。
	if enums.NormalizeRole(account.Role) != enums.NormalizeRole(cached.Role) {
		return account, ErrSessionInvalid
	}
	return account, nil
}

// IssueSession 原子替换同类型会话，并核对登录校验时的账号快照。
func (receiver *WafTokenInfoService) IssueSession(expected model.Account, accessToken, ip, fingerprint, loginType, plainPassword string) (*model.TokenInfo, error) {
	// 存量非 bcrypt 口令的透明升级哈希在持锁前算好，避免长耗时哈希放大全局串行窗口。
	var upgradedHash string
	if !utils.IsBcryptHash(expected.LoginPassword) {
		hash, err := utils.BcryptHash(plainPassword)
		if err != nil {
			return nil, err
		}
		upgradedHash = hash
	}
	accountSessionMu.Lock()
	defer accountSessionMu.Unlock()
	var token *model.TokenInfo
	err := accountSessionTransaction(func(tx *gorm.DB) error {
		var current model.Account
		err := accountSessionScope(tx).Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", expected.Id).First(&current).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrSessionInvalid
		}
		if err != nil {
			return sessionDBError(err)
		}
		if current.LoginAccount != expected.LoginAccount || current.LoginPassword != expected.LoginPassword || current.Role != expected.Role || current.Status != expected.Status || current.NeedChangePassword != expected.NeedChangePassword || current.PwdUpdateTime != expected.PwdUpdateTime {
			return ErrSessionInvalid
		}
		if upgradedHash != "" {
			if err = accountSessionScope(tx.Model(&model.Account{})).Where("id = ?", current.Id).Update("login_password", upgradedHash).Error; err != nil {
				return sessionDBError(err)
			}
		}
		if err = accountSessionScope(tx).Where("login_account = ? AND login_type = ?", current.LoginAccount, loginType).Delete(&model.TokenInfo{}).Error; err != nil {
			return sessionDBError(err)
		}
		now := customtype.JsonTime(time.Now())
		token = &model.TokenInfo{BaseOrm: baseorm.BaseOrm{Id: uuid.GenUUID(), Tenant_ID: global.GWAF_TENANT_ID, USER_CODE: global.GWAF_USER_CODE, CREATE_TIME: now, UPDATE_TIME: now}, LoginAccount: current.LoginAccount, AccessToken: accessToken, LoginIp: ip, DeviceFingerprint: fingerprint, LoginType: loginType, Role: enums.NormalizeRole(current.Role)}
		return sessionDBError(tx.Create(token).Error)
	})
	if err != nil {
		return nil, err
	}
	return token, nil
}

func accountSessionTransaction(fn func(*gorm.DB) error) error {
	tx := global.GWAF_LOCAL_DB.Begin()
	if tx.Error != nil {
		return sessionDBError(tx.Error)
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return sessionDBError(tx.Commit().Error)
}

func revokeAccountSessions(tx *gorm.DB, login string) error {
	return sessionDBError(accountSessionScope(tx).Where("login_account = ?", login).Delete(&model.TokenInfo{}).Error)
}
