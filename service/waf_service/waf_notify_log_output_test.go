package waf_service

import (
	"SamWaf/common/zlog"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func attachNotifyLogObserver(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmpDir, err := os.MkdirTemp("", "samwaf-notify-log-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SamWafIDE", "1")
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatal(err)
	}
	zlog.FileName = "notify_test.log"
	zlog.InitZLog(false, "json")
	obsCore, logs := observer.New(zapcore.InfoLevel)
	zlog.AddCore(obsCore)

	t.Cleanup(func() {
		_ = os.Chdir(oldWd)
		_ = os.RemoveAll(tmpDir)
	})
	return logs
}

func TestSendToChannelLogsSuccessAndFailure(t *testing.T) {
	setupNotifySubTestDBs(t)
	logs := attachNotifyLogObserver(t)

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	t.Cleanup(okSrv.Close)

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"errcode":40001,"errmsg":"invalid token"}`))
	}))
	t.Cleanup(failSrv.Close)

	sub := model.NotifySubscription{
		BaseOrm:     baseorm.BaseOrm{Id: "sub-log-1"},
		ChannelId:   "ch-log-1",
		MessageType: model.MSG_TYPE_ATTACK_INFO,
		Status:      1,
	}

	okCh := model.NotifyChannel{
		BaseOrm:    baseorm.BaseOrm{Id: "ch-log-1"},
		Name:       "钉钉主通道",
		Type:       "dingtalk",
		WebhookURL: okSrv.URL,
		Secret:     "SECRET_MUST_NOT_LEAK",
		Status:     1,
	}
	WafNotifySenderServiceApp.sendToChannel(okCh, sub, model.MSG_TYPE_ATTACK_INFO, "测试标题", "SECRET_BODY_MUST_NOT_LEAK", "default")

	failCh := model.NotifyChannel{
		BaseOrm:    baseorm.BaseOrm{Id: "ch-log-2"},
		Name:       "钉钉失败通道",
		Type:       "dingtalk",
		WebhookURL: failSrv.URL,
		Status:     1,
	}
	WafNotifySenderServiceApp.sendToChannel(failCh, sub, model.MSG_TYPE_ATTACK_INFO, "测试标题", "正文", "default")

	if err := WafNotifySenderServiceApp.SendTestToSubscription(sub, okCh, "", ""); err != nil {
		t.Fatalf("expected test send success, got %v", err)
	}

	var infoHits, errorHits, testInfoHits int
	for _, entry := range logs.All() {
		raw := fmt.Sprintf("%s %v", entry.Message, entry.ContextMap())
		if strings.Contains(raw, "SECRET_MUST_NOT_LEAK") || strings.Contains(raw, "SECRET_BODY_MUST_NOT_LEAK") {
			t.Fatalf("sensitive content leaked into log: %s", raw)
		}
		if entry.Level == zapcore.InfoLevel && entry.Message == "notification sent successfully" {
			infoHits++
			if !strings.Contains(raw, "钉钉主通道") || !strings.Contains(raw, "dingtalk") || !strings.Contains(raw, model.MSG_TYPE_ATTACK_INFO) || !strings.Contains(raw, "sub-log-1") {
				t.Fatalf("missing expected context in info log: %s", raw)
			}
			if strings.Contains(raw, "test true") {
				testInfoHits++
			}
		}
		if entry.Level == zapcore.ErrorLevel && strings.HasPrefix(entry.Message, "notification send failed:") {
			errorHits++
			if !strings.Contains(raw, "钉钉失败通道") || !strings.Contains(raw, "dingtalk") || !strings.Contains(raw, model.MSG_TYPE_ATTACK_INFO) || !strings.Contains(raw, "sub-log-1") {
				t.Fatalf("missing expected context in error log: %s", raw)
			}
		}
	}

	if infoHits != 2 {
		t.Fatalf("expected 2 info logs (1 normal + 1 test), got %d", infoHits)
	}
	if testInfoHits != 1 {
		t.Fatalf("expected 1 test info log, got %d", testInfoHits)
	}
	if errorHits != 1 {
		t.Fatalf("expected 1 error log, got %d", errorHits)
	}
}
