package waftask

import (
	"SamWaf/common/uuid"
	"SamWaf/common/wsmsg"
	"SamWaf/common/zlog"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/service/waf_service"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

const (
	upgradeDelayPrefix  = "升级成功，当前版本为："
	upgradeDelayDescSep = " 版本说明:"
)

// parseUpgradeDelayAttach 从升级结果延迟消息中提取结构化的版本与更新说明，
// 供前端按当前语言渲染富文本弹窗，同时保留 DelayContent 兼容旧版前端。
func parseUpgradeDelayAttach(content string) map[string]string {
	if !strings.HasPrefix(content, upgradeDelayPrefix) {
		return nil
	}
	rest := strings.TrimPrefix(content, upgradeDelayPrefix)
	version := rest
	releaseNotes := ""
	if idx := strings.Index(rest, upgradeDelayDescSep); idx >= 0 {
		version = rest[:idx]
		releaseNotes = rest[idx+len(upgradeDelayDescSep):]
	}
	version = strings.TrimSpace(version)
	releaseNotes = strings.TrimSpace(releaseNotes)
	if version == "" && releaseNotes == "" {
		return nil
	}
	return map[string]string{
		"version":       version,
		"release_notes": releaseNotes,
	}
}

// TaskDelayInfo 定时发送延迟信息
func TaskDelayInfo() {
	zlog.Debug("TaskDelayInfo")
	models, count, err := waf_service.WafDelayMsgServiceApp.GetAllList()
	if err == nil {
		if count > 0 {
			for i := 0; i < len(models); i++ {
				msg := models[i]

				cmdType := "Info"
				var attach interface{}
				if msg.DelayType == "升级结果" {
					cmdType = "RELOAD_PAGE"
					if parsed := parseUpgradeDelayAttach(msg.DelayContent); parsed != nil {
						attach = parsed
					}
				}
				dataPacket := model.MsgDataPacket{
					MessageId:           uuid.GenUUID(),
					MessageType:         msg.DelayType,
					MessageData:         msg.DelayContent,
					MessageAttach:       attach,
					MessageDateTime:     time.Now().Format("2006-01-02 15:04:05"),
					MessageUnReadStatus: true,
				}
				//发送websocket：走会话管理器统一出口，内部按连接加锁 + 写超时；
				//报文按连接各自的会话密钥组装（v2 连接一份，旧连接回落 legacy）
				sendSuccess := global.GWebSocket.BroadcastBuild(websocket.TextMessage, func(keyID string) ([]byte, error) {
					msgBytes, err := wsmsg.Build(keyID, dataPacket, cmdType)
					if err != nil {
						zlog.Debug("组装延迟消息报文错误", err)
					}
					return msgBytes, err
				})

				if sendSuccess > 0 {
					waf_service.WafDelayMsgServiceApp.DelApi(msg.Id)
				}

			}
		}
	}
}
