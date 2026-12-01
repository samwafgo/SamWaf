package wafbackup

import (
	"SamWaf/customtype"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

var (
	jsonTimeType = reflect.TypeOf(customtype.JsonTime{})
	timeType     = reflect.TypeOf(time.Time{})
	byteSliceTyp = reflect.TypeOf([]byte(nil))
)

// ParseModelSchema 解析模型的 GORM 元数据（自动覆盖所有持久化列，含 json:"-" 数据库列，跳过 gorm:"-"）。
func ParseModelSchema(db *gorm.DB, modelPtr any) (*schema.Schema, error) {
	var namer schema.Namer
	if db != nil && db.Config != nil && db.Config.NamingStrategy != nil {
		namer = db.Config.NamingStrategy
	} else {
		namer = schema.NamingStrategy{}
	}
	return schema.Parse(modelPtr, &sync.Map{}, namer)
}

// ExportTableRows 通用行提取器：读取指定模型在当前租户/用户下的全部行，
// 按真实数据库列名导出为 JSON 可移植 map 列表（自动包含 json:"-" 数据库列，已有表增删列 0 改代码）。
func ExportTableRows(
	db *gorm.DB,
	modelPtr any,
	tenantID, userCode string,
	excludeCols map[string]bool,
	extraWhere func(*gorm.DB) *gorm.DB,
) (string, []map[string]any, error) {
	s, err := ParseModelSchema(db, modelPtr)
	if err != nil {
		return "", nil, fmt.Errorf("解析模型结构失败: %w", err)
	}

	elemType := s.ModelType
	sliceVal := reflect.New(reflect.SliceOf(elemType))

	q := db.Model(modelPtr)
	q = applyTenantScope(q, s, tenantID, userCode)
	if extraWhere != nil {
		q = extraWhere(q)
	}
	if err := q.Find(sliceVal.Interface()).Error; err != nil {
		return s.Table, nil, fmt.Errorf("读取表 %s 失败: %w", s.Table, err)
	}

	rowsSlice := sliceVal.Elem()
	ctx := context.Background()
	out := make([]map[string]any, 0, rowsSlice.Len())
	for i := 0; i < rowsSlice.Len(); i++ {
		elem := rowsSlice.Index(i)
		row := make(map[string]any, len(s.Fields))
		for _, f := range s.Fields {
			if f.DBName == "" || f.IgnoreMigration {
				continue
			}
			colLower := strings.ToLower(f.DBName)
			if excludeCols[colLower] {
				continue
			}
			val, _ := f.ValueOf(ctx, elem)
			row[f.DBName] = encodeFieldValue(val)
		}
		out = append(out, row)
	}
	return s.Table, out, nil
}

// PrepareImportRow 根据目标机当前模型 GORM Schema 对备份行做列交集对齐、类型还原与租户重写：
//   - 目标机没有的列（高版本新增列）自动安全忽略并记入 ignoredCols
//   - 备份里没有的列（目标机新增列）不写入 map，交由表默认值/零值兜底
//   - 所有交集列（含 0/false/"" 零值）均显式写入 map，避免 GORM default 标签吞零值
func PrepareImportRow(
	s *schema.Schema,
	rawRow map[string]any,
	tenantID, userCode string,
	excludeCols map[string]bool,
) (typed map[string]any, ignoredCols []string, err error) {
	fieldByLower := make(map[string]*schema.Field, len(s.Fields))
	for _, f := range s.Fields {
		if f.DBName == "" || f.IgnoreMigration {
			continue
		}
		fieldByLower[strings.ToLower(f.DBName)] = f
	}

	typed = make(map[string]any, len(rawRow))
	for k, v := range rawRow {
		kl := strings.ToLower(k)
		if excludeCols[kl] {
			continue
		}
		f, ok := fieldByLower[kl]
		if !ok {
			ignoredCols = append(ignoredCols, k)
			continue
		}
		conv, cerr := decodeFieldValue(f.FieldType, v)
		if cerr != nil {
			return nil, nil, fmt.Errorf("表 %s 列 %s 类型转换失败: %w", s.Table, f.DBName, cerr)
		}
		typed[f.DBName] = conv
	}

	// 自动重写 tenant_id / user_code（通用规则，跨设备后立即可见）。
	if tf, ok := fieldByLower["tenant_id"]; ok && tenantID != "" {
		typed[tf.DBName] = tenantID
	}
	if uf, ok := fieldByLower["user_code"]; ok && userCode != "" {
		typed[uf.DBName] = userCode
	}
	return typed, ignoredCols, nil
}

// applyTenantScope 在模型存在 tenant_id / user_code 列时附加显式过滤条件。
func applyTenantScope(q *gorm.DB, s *schema.Schema, tenantID, userCode string) *gorm.DB {
	for _, f := range s.Fields {
		switch strings.ToLower(f.DBName) {
		case "tenant_id":
			if tenantID != "" {
				q = q.Where(f.DBName+" = ?", tenantID)
			}
		case "user_code":
			if userCode != "" {
				q = q.Where(f.DBName+" = ?", userCode)
			}
		}
	}
	return q
}

func schemaHasColumn(s *schema.Schema, lowerCol string) (string, bool) {
	for _, f := range s.Fields {
		if strings.ToLower(f.DBName) == lowerCol {
			return f.DBName, true
		}
	}
	return "", false
}

func encodeFieldValue(val any) any {
	if val == nil {
		return nil
	}
	switch v := val.(type) {
	case customtype.JsonTime:
		tm := time.Time(v)
		if tm.IsZero() {
			return nil
		}
		return tm.UTC().Format(time.RFC3339Nano)
	case *customtype.JsonTime:
		if v == nil || time.Time(*v).IsZero() {
			return nil
		}
		return time.Time(*v).UTC().Format(time.RFC3339Nano)
	case time.Time:
		if v.IsZero() {
			return nil
		}
		return v.UTC().Format(time.RFC3339Nano)
	case *time.Time:
		if v == nil || v.IsZero() {
			return nil
		}
		return v.UTC().Format(time.RFC3339Nano)
	case []byte:
		if v == nil {
			return nil
		}
		return base64.StdEncoding.EncodeToString(v)
	case json.RawMessage:
		if len(v) == 0 {
			return nil
		}
		return string(v)
	default:
		return val
	}
}

func decodeFieldValue(ft reflect.Type, v any) (any, error) {
	if ft.Kind() == reflect.Ptr {
		if v == nil {
			return nil, nil
		}
		inner, err := decodeFieldValue(ft.Elem(), v)
		if err != nil || inner == nil {
			return nil, err
		}
		ptr := reflect.New(ft.Elem())
		iv := reflect.ValueOf(inner)
		if iv.Type().AssignableTo(ft.Elem()) {
			ptr.Elem().Set(iv)
			return ptr.Interface(), nil
		}
		if iv.Type().ConvertibleTo(ft.Elem()) {
			ptr.Elem().Set(iv.Convert(ft.Elem()))
			return ptr.Interface(), nil
		}
		return ptr.Interface(), nil
	}

	if ft == jsonTimeType {
		if v == nil || v == "" {
			return nil, nil // 保持 NULL，兼容 MySQL 严格模式
		}
		tm, err := parsePortableTime(v)
		if err != nil {
			return nil, err
		}
		if tm.IsZero() {
			return nil, nil
		}
		return customtype.JsonTime(tm), nil
	}
	if ft == timeType {
		if v == nil || v == "" {
			return nil, nil
		}
		return parsePortableTime(v)
	}
	if ft == byteSliceTyp {
		if v == nil {
			return []byte(nil), nil
		}
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("期望 base64 字符串，实际 %T", v)
		}
		if s == "" {
			return []byte{}, nil
		}
		return base64.StdEncoding.DecodeString(s)
	}

	if v == nil {
		return reflect.Zero(ft).Interface(), nil
	}

	switch ft.Kind() {
	case reflect.String:
		switch x := v.(type) {
		case string:
			return x, nil
		case json.Number:
			return x.String(), nil
		default:
			return fmt.Sprintf("%v", v), nil
		}
	case reflect.Bool:
		switch x := v.(type) {
		case bool:
			return x, nil
		case json.Number:
			n, _ := x.Int64()
			return n != 0, nil
		case float64:
			return x != 0, nil
		case string:
			return strings.EqualFold(x, "true") || x == "1", nil
		default:
			return false, fmt.Errorf("无法转为 bool: %T", v)
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, err := toInt64(v)
		if err != nil {
			return nil, err
		}
		return reflect.ValueOf(n).Convert(ft).Interface(), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, err := toUint64(v)
		if err != nil {
			return nil, err
		}
		return reflect.ValueOf(n).Convert(ft).Interface(), nil
	case reflect.Float32, reflect.Float64:
		f, err := toFloat64(v)
		if err != nil {
			return nil, err
		}
		return reflect.ValueOf(f).Convert(ft).Interface(), nil
	default:
		// 例如 json.RawMessage 或自定义切片/结构体类型
		if s, ok := v.(string); ok && ft == reflect.TypeOf(json.RawMessage{}) {
			return json.RawMessage(s), nil
		}
		return v, nil
	}
}

func parsePortableTime(v any) (time.Time, error) {
	switch x := v.(type) {
	case time.Time:
		return x, nil
	case customtype.JsonTime:
		return time.Time(x), nil
	case string:
		s := strings.TrimSpace(x)
		if s == "" || strings.HasPrefix(s, "0000-00-00") || strings.HasPrefix(s, "0001-01-01") {
			return time.Time{}, nil
		}
		for _, layout := range []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02 15:04:05",
			"2006-01-02 15:04:05.999999999",
		} {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm, nil
			}
		}
		return time.Time{}, fmt.Errorf("无法解析时间格式: %q", s)
	default:
		return time.Time{}, fmt.Errorf("无法解析时间类型: %T", v)
	}
}

func toInt64(v any) (int64, error) {
	switch x := v.(type) {
	case int:
		return int64(x), nil
	case int8:
		return int64(x), nil
	case int16:
		return int64(x), nil
	case int32:
		return int64(x), nil
	case int64:
		return x, nil
	case uint64:
		return int64(x), nil
	case float64:
		return int64(x), nil
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n, nil
		}
		f, err := x.Float64()
		return int64(f), err
	case string:
		if strings.TrimSpace(x) == "" {
			return 0, nil
		}
		return strconv.ParseInt(strings.TrimSpace(x), 10, 64)
	case bool:
		if x {
			return 1, nil
		}
		return 0, nil
	default:
		return 0, fmt.Errorf("无法转为 int64: %T", v)
	}
}

func toUint64(v any) (uint64, error) {
	switch x := v.(type) {
	case uint:
		return uint64(x), nil
	case uint64:
		return x, nil
	case int64:
		if x < 0 {
			return 0, nil
		}
		return uint64(x), nil
	case float64:
		if x < 0 {
			return 0, nil
		}
		return uint64(x), nil
	case json.Number:
		if n, err := strconv.ParseUint(x.String(), 10, 64); err == nil {
			return n, nil
		}
		f, err := x.Float64()
		if f < 0 {
			return 0, err
		}
		return uint64(f), err
	case string:
		if strings.TrimSpace(x) == "" {
			return 0, nil
		}
		return strconv.ParseUint(strings.TrimSpace(x), 10, 64)
	default:
		return 0, fmt.Errorf("无法转为 uint64: %T", v)
	}
}

func toFloat64(v any) (float64, error) {
	switch x := v.(type) {
	case float32:
		return float64(x), nil
	case float64:
		return x, nil
	case int64:
		return float64(x), nil
	case int:
		return float64(x), nil
	case json.Number:
		return x.Float64()
	case string:
		if strings.TrimSpace(x) == "" {
			return 0, nil
		}
		return strconv.ParseFloat(strings.TrimSpace(x), 64)
	default:
		return 0, fmt.Errorf("无法转为 float64: %T", v)
	}
}
