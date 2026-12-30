package zlog

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func textHasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func observedFields(entry observer.LoggedEntry) map[string]interface{} {
	enc := zapcore.NewMapObjectEncoder()
	for _, f := range entry.Context {
		f.AddTo(enc)
	}
	return enc.Fields
}

func assertEntryLocalized(t *testing.T, label string, entry observer.LoggedEntry) map[string]interface{} {
	t.Helper()
	if textHasHan(entry.Message) {
		t.Errorf("%s: message contains Han: %q", label, entry.Message)
	}
	fields := observedFields(entry)
	flat := fmt.Sprintf("%v", fields)
	if textHasHan(flat) {
		t.Errorf("%s: fields contain Han: %s", label, flat)
	}
	for _, bad := range []string{"Operation failed", "Не удалось выполнить операцию", "unmapped Chinese template"} {
		if strings.Contains(entry.Message, bad) || strings.Contains(flat, bad) {
			t.Errorf("%s: output contains %q: msg=%q fields=%s", label, bad, entry.Message, flat)
		}
	}
	return fields
}

func TestWafinitDatasetLiteralsThroughLogFunctions(t *testing.T) {
	oldLogger := logger
	defer func() { logger = oldLogger }()

	core, logs := observer.New(zapcore.DebugLevel)
	logger = zap.New(core)

	resourceTypes := []string{"owasp", "captcha", "capjs", "httpauth", "access"}
	for _, rt := range resourceTypes {
		check := func(label, field, wantSub string, fn func()) {
			t.Helper()
			fn()
			entries := logs.TakeAll()
			if len(entries) != 1 {
				t.Fatalf("%s/%s: expected 1 entry, got %d", rt, label, len(entries))
			}
			fields := assertEntryLocalized(t, rt+"/"+label, entries[0])
			if field == "" {
				return
			}
			v, ok := fields[field]
			if !ok {
				t.Fatalf("%s/%s: field %q missing: %v", rt, label, field, fields)
			}
			if got := fmt.Sprint(v); !strings.Contains(got, wantSub) {
				t.Errorf("%s/%s: field %q = %q, want substring %q", rt, label, field, got, wantSub)
			}
		}

		check("info dataset check", "info", "detect "+rt+" dataset", func() {
			Info("CheckResourceRelease", "检测"+rt+"数据集合")
		})
		check("info dataset updated", "info", rt+" dataset updated.", func() {
			Info("CheckResourceRelease", rt+"数据集已更新.")
		})
		check("info version latest", "info", rt+" version is up to date, no release needed.", func() {
			Info("CheckResourceRelease", rt+"版本号是最新的，不需要释放.")
		})
		check("warn user modified", "warn", "keeping user version", func() {
			Warn("ReleaseFiles", rt+" 该文件已被修改，保留用户版本，新版本另存为:/data/"+rt+"/cfg.txt.new")
		})
		check("error manifest write", "err", "write release manifest failed:", func() {
			Error("ReleaseFiles", "写入释放记录失败:"+rt+" EACCES")
		})
		check("debug dataset check", "debug", "detect "+rt+" dataset", func() {
			Debug("CheckResourceRelease", "检测"+rt+"数据集合")
		})
		check("info directory created", "info", rt+" Directory created:/data/"+rt, func() {
			Info("CheckResourceRelease", rt+" Directory created:/data/"+rt)
		})
		check("info no version file", "info", "No version file found, using default version: 1.0.0", func() {
			Info("CheckResourceRelease", "No version file found, using default version: 1.0.0")
		})
		check("info created cn", "info", "dataset directory created:/data/"+rt, func() {
			Info("CheckResourceRelease", "数据集目录已创建:/data/"+rt)
		})
		check("info no version cn", "info", "no version file found, using default version: 1.0.0", func() {
			Info("CheckResourceRelease", "未找到版本文件，使用默认版本: 1.0.0")
		})
		check("InfoCall detail", "detail", "detect "+rt+" dataset", func() {
			InfoCall("CheckResourceRelease", zap.String("detail", "检测"+rt+"数据集合"))
		})
		check("WarnCall detail", "detail", rt+" dataset updated.", func() {
			WarnCall("CheckResourceRelease", zap.String("detail", rt+"数据集已更新."))
		})
		check("ErrorCall detail", "detail", rt+" version is up to date, no release needed.", func() {
			ErrorCall("CheckResourceRelease", zap.String("detail", rt+"版本号是最新的，不需要释放."))
		})
		check("DebugCall detail", "detail", "detect "+rt+" dataset", func() {
			DebugCall("CheckResourceRelease", zap.String("detail", "检测"+rt+"数据集合"))
		})
		check("WarnFields detail", "detail", "new version saved as:/data/"+rt+"/cfg.txt.new", func() {
			WarnFields("ReleaseFiles", zap.String("detail", rt+" 该文件已被修改，保留用户版本，新版本另存为:/data/"+rt+"/cfg.txt.new"))
		})
	}
}

func TestPrepareLogInterLocalizesValuesAndKeys(t *testing.T) {
	out := prepareLogInter([]interface{}{
		"数据", "检测owasp数据集合",
		"password", "SecretPw1",
		"检测", errors.New("检测captcha数据集合"),
		"检测capjs数据集合",
	})
	want := []interface{}{
		"data", "detect owasp dataset",
		"password", "***",
		"detect", "detect captcha dataset",
		"detect capjs dataset",
	}
	if len(out) != len(want) {
		t.Fatalf("prepareLogInter length = %d, want %d: %v", len(out), len(want), out)
	}
	for i := range want {
		if fmt.Sprint(out[i]) != fmt.Sprint(want[i]) {
			t.Errorf("prepareLogInter[%d] = %q, want %q", i, fmt.Sprint(out[i]), fmt.Sprint(want[i]))
		}
	}
}

func TestServerLogVariadicValuesAndKeysLocalized(t *testing.T) {
	oldLogger := logger
	defer func() { logger = oldLogger }()

	core, logs := observer.New(zapcore.DebugLevel)
	logger = zap.New(core)

	check := func(label string, fn func()) (observer.LoggedEntry, map[string]interface{}) {
		t.Helper()
		fn()
		entries := logs.TakeAll()
		if len(entries) != 1 {
			t.Fatalf("%s: expected 1 entry, got %d", label, len(entries))
		}
		return entries[0], assertEntryLocalized(t, label, entries[0])
	}

	_, fields := check("Info pair key/value", func() {
		Info("CheckResourceRelease", "数据", "检测owasp数据集合")
	})
	if got := fmt.Sprint(fields["info"]); got != "[data detect owasp dataset]" {
		t.Errorf("Info key/value = %q", got)
	}

	_, fields = check("Info sensitive value", func() {
		Info("CheckResourceRelease", "password", "检测owasp数据集合")
	})
	if got := fmt.Sprint(fields["info"]); got != "[password ***]" {
		t.Errorf("Info sensitive pair = %q", got)
	}

	entry, fields := check("Info message localized", func() {
		Info("检测access数据集合", "detail", "检测capjs数据集合")
	})
	if entry.Message != "detect access dataset" {
		t.Errorf("Info message = %q", entry.Message)
	}
	if got := fmt.Sprint(fields["info"]); !strings.Contains(got, "detect capjs dataset") {
		t.Errorf("Info fields = %q", got)
	}

	_, fields = check("Warn pair", func() {
		Warn("CheckResourceRelease", "detail", "检测capjs数据集合")
	})
	if got := fmt.Sprint(fields["warn"]); got != "[detail detect capjs dataset]" {
		t.Errorf("Warn pair = %q", got)
	}

	_, fields = check("Debug pair", func() {
		Debug("CheckResourceRelease", "detail", "检测httpauth数据集合")
	})
	if got := fmt.Sprint(fields["debug"]); got != "[detail detect httpauth dataset]" {
		t.Errorf("Debug pair = %q", got)
	}

	_, fields = check("Error key and error value", func() {
		Error("CheckResourceRelease", "错误", errors.New("检测captcha数据集合"))
	})
	if got := fmt.Sprint(fields["err"]); got != "[error detect captcha dataset]" {
		t.Errorf("Error pair = %q", got)
	}

	entry, fields = check("Error secret error value", func() {
		Error("cache failed", errors.New("token=SecretErrValue99 连接失败"))
	})
	if entry.Message != "cache failed" {
		t.Errorf("Error message = %q", entry.Message)
	}
	got := fmt.Sprint(fields["err"])
	if strings.Contains(got, "SecretErrValue99") {
		t.Errorf("Error value leaked secret: %q", got)
	}
	if !strings.Contains(got, "connection failed") || !strings.Contains(got, "***") {
		t.Errorf("Error value not translated/masked: %q", got)
	}

	_, fields = check("Info string slice value", func() {
		Info("CheckResourceRelease", "list", []string{"检测owasp数据集合", "检测captcha数据集合"})
	})
	if got := fmt.Sprint(fields["info"]); got != "[list [detect owasp dataset detect captcha dataset]]" {
		t.Errorf("Info slice value = %q", got)
	}
}

type hanLogStringer struct{}

func (hanLogStringer) String() string { return "检测captcha数据集合 token=SecretStringer77" }

type hanLogStruct struct {
	Host     string `json:"host"`
	Message  string `json:"message"`
	Password string `json:"password"`
}

func TestServerLogZapFieldsMapsAndStructsLocalized(t *testing.T) {
	oldLogger := logger
	defer func() { logger = oldLogger }()

	core, logs := observer.New(zapcore.DebugLevel)
	logger = zap.New(core)

	DebugCall("configured",
		zap.String("detail", "检测owasp数据集合"),
		zap.String("error", "连接失败 password=SecretField11"),
		zap.String("password", "检测owasp数据集合"),
		zap.Stringer("stringer", hanLogStringer{}),
		zap.Binary("bin", []byte("检测httpauth数据集合")),
		zap.Any("cfg", map[string]interface{}{
			"数据":       "检测capjs数据集合",
			"password": "SecretMap22",
			"nested":   map[string]string{"路径": "检测access数据集合", "token": "SecretNested33"},
			"list":     []string{"检测owasp数据集合"},
			"items":    []interface{}{"检测captcha数据集合"},
			"struct":   hanLogStruct{Host: "example.com", Message: "检测capjs数据集合", Password: "SecretStruct44"},
		}),
		zap.Any("items", []interface{}{"检测owasp数据集合"}),
	)

	entries := logs.TakeAll()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	fields := assertEntryLocalized(t, "DebugCall fields", entries[0])

	wantStrings := map[string]string{
		"detail":   "detect owasp dataset",
		"error":    "connection failed password=***",
		"password": "***",
		"stringer": "detect captcha dataset token=***",
		"bin":      "detect httpauth dataset",
	}
	for key, want := range wantStrings {
		if got, _ := fields[key].(string); got != want {
			t.Errorf("field %q = %q, want %q", key, got, want)
		}
	}
	cfg := fmt.Sprint(fields["cfg"])
	for _, want := range []string{
		"data:detect capjs dataset",
		"path:detect access dataset",
		"list:[detect owasp dataset]",
		"items:[detect captcha dataset]",
		"host:example.com",
		"message:detect capjs dataset",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("cfg missing %q: %s", want, cfg)
		}
	}
	flat := fmt.Sprintf("%v", fields)
	for _, sec := range []string{"SecretField11", "SecretStringer77", "SecretMap22", "SecretNested33", "SecretStruct44"} {
		if strings.Contains(flat, sec) {
			t.Errorf("secret %q leaked: %s", sec, flat)
		}
	}
	if got := fmt.Sprint(fields["items"]); got != "[detect owasp dataset]" {
		t.Errorf("items = %q", got)
	}
}

func TestSanitizeZapFieldErrorTypeAndErrorCallLocalized(t *testing.T) {
	oldLogger := logger
	defer func() { logger = oldLogger }()

	core, logs := observer.New(zapcore.DebugLevel)
	logger = zap.New(core)

	ErrorCall("cause",
		zap.NamedError("cause", errors.New("检测capjs数据集合")),
		zap.Any("any_err", errors.New("检测owasp数据集合")),
	)

	entries := logs.TakeAll()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	fields := assertEntryLocalized(t, "ErrorCall", entries[0])
	if got, _ := fields["cause"].(string); got != "detect capjs dataset" {
		t.Errorf("cause = %q", got)
	}
	if got := fmt.Sprint(fields["any_err"]); got != "detect owasp dataset" {
		t.Errorf("any_err = %q", got)
	}

	strFallback := sanitizeZapField(zapcore.Field{Key: "e", Type: zapcore.ErrorType, String: "连接失败"})
	if strFallback.Key != "e" || strFallback.String != "connection failed" {
		t.Errorf("ErrorType string fallback = %+v", strFallback)
	}
	ifaceFallback := sanitizeZapField(zapcore.Field{Key: "e2", Type: zapcore.ErrorType, Interface: "检测httpauth数据集合"})
	if ifaceFallback.Key != "e2" || ifaceFallback.String != "detect httpauth dataset" {
		t.Errorf("ErrorType interface fallback = %+v", ifaceFallback)
	}
}

func TestUserEntityNameLogFieldsPreserveChinese(t *testing.T) {
	oldLogger := logger
	defer func() { logger = oldLogger }()

	core, logs := observer.New(zapcore.DebugLevel)
	logger = zap.New(core)

	Info("notification sent successfully", "channel_name", "钉钉主通道", "channel_type", "dingtalk")
	entries := logs.TakeAll()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	fields := observedFields(entries[0])
	got := fmt.Sprint(fields["info"])
	if !strings.Contains(got, "钉钉主通道") {
		t.Fatalf("user channel_name was translated: %q", got)
	}
	if strings.Contains(got, "details") || strings.Contains(got, "DingTalk main") {
		t.Fatalf("user channel_name turned into translated text: %q", got)
	}
	if !strings.Contains(got, "dingtalk") {
		t.Fatalf("channel_type lost: %q", got)
	}

	f := sanitizeZapField(zap.String("channel_name", "钉钉失败通道"))
	if f.String != "钉钉失败通道" {
		t.Fatalf("zap.String user channel_name changed: %q", f.String)
	}
}
