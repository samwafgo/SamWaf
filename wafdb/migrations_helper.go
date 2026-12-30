package wafdb

import (
	"SamWaf/wafdb/dialect"
	"fmt"
	"strings"

	"gorm.io/gorm"
)

// checkIndexExists reports whether indexName exists on tableName.
// Uses GORM's dialect-aware Migrator so it works on SQLite, MySQL, and SQL Server.
func checkIndexExists(db *gorm.DB, tableName, indexName string) bool {
	return db.Migrator().HasIndex(tableName, indexName)
}

// safeCreateIndex creates the named index only when it does not already exist.
// createSQL must be a SQLite-style "CREATE [UNIQUE] INDEX IF NOT EXISTS ..." statement;
// for MySQL the "IF NOT EXISTS" clause is stripped before execution because MySQL
// does not support it on CREATE INDEX.
func safeCreateIndex(tx *gorm.DB, table, indexName, createSQL string) error {
	if tx.Migrator().HasIndex(table, indexName) {
		return nil
	}
	execSQL := createSQL
	if dialect.Get().Name() == "mysql" {
		execSQL = strings.Replace(createSQL, "IF NOT EXISTS ", "", 1)
	}
	return tx.Exec(execSQL).Error
}

// safeDropIndex drops the named index only when it exists.
// MySQL requires the table name in the DROP statement; SQLite uses IF NOT EXISTS.
func safeDropIndex(tx *gorm.DB, table, indexName string) error {
	if !tx.Migrator().HasIndex(table, indexName) {
		return nil
	}
	if dialect.Get().Name() == "mysql" {
		return tx.Exec(fmt.Sprintf("DROP INDEX `%s` ON `%s`", indexName, table)).Error
	}
	return tx.Exec(fmt.Sprintf("DROP INDEX IF EXISTS %s", indexName)).Error
}

// migrateRenameColumn 将旧列名安全迁移到新列名（保留原数据，兼容 SQLite/MySQL/PostgreSQL，幂等）。
// isText 为 true 时双列异常回填按空串判断，否则按 0 判断。
// 仅用于固定白名单列名的迁移脚本，不接受外部输入。
func migrateRenameColumn(tx *gorm.DB, dst interface{}, tableName, oldCol, newCol, fieldName string, isText bool) error {
	if !tx.Migrator().HasTable(dst) {
		return nil
	}
	hasOld := tx.Migrator().HasColumn(dst, oldCol)
	hasNew := tx.Migrator().HasColumn(dst, newCol)

	switch {
	case hasOld && !hasNew:
		if err := tx.Migrator().RenameColumn(dst, oldCol, newCol); err != nil {
			return fmt.Errorf("重命名 %s.%s -> %s 失败: %w", tableName, oldCol, newCol, err)
		}
		return nil
	case hasOld && hasNew:
		// 异常情况下新旧两列同时存在：将旧列有效数据回填到新列（不覆盖新列已有非空/非零值）
		var backfillSQL string
		if isText {
			backfillSQL = fmt.Sprintf(
				"UPDATE %s SET %s = %s WHERE (%s IS NULL OR %s = '') AND %s IS NOT NULL AND %s != ''",
				tableName, newCol, oldCol, newCol, newCol, oldCol, oldCol,
			)
		} else {
			backfillSQL = fmt.Sprintf(
				"UPDATE %s SET %s = %s WHERE (%s IS NULL OR %s = 0) AND %s IS NOT NULL AND %s != 0",
				tableName, newCol, oldCol, newCol, newCol, oldCol, oldCol,
			)
		}
		if err := tx.Exec(backfillSQL).Error; err != nil {
			return fmt.Errorf("回填 %s.%s -> %s 数据失败: %w", tableName, oldCol, newCol, err)
		}
		_ = tx.Migrator().DropColumn(dst, oldCol)
		return nil
	case !hasOld && !hasNew:
		if err := tx.Migrator().AddColumn(dst, fieldName); err != nil {
			return fmt.Errorf("新增 %s.%s 列失败: %w", tableName, newCol, err)
		}
		return nil
	default:
		// !hasOld && hasNew：已是目标结构
		return nil
	}
}
