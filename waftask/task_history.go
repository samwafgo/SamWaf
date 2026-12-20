package waftask

import (
	"SamWaf/common/zlog"
	"SamWaf/utils"
	"errors"
	"os"
	"time"
)

// TaskDeleteHistoryInfo 定时删除指定历史信息（实时表按行清理 + 过期归档分区整表/整文件回收）
func TaskDeleteHistoryInfo() {
	zlog.Debug("TaskDeleteHistoryInfo")
	if _, err := RunLogCleanup("auto"); err != nil {
		if errors.Is(err, ErrLogMaintBusy) {
			zlog.Warn("TaskDeleteHistoryInfo: 已有日志清理或压缩任务运行中，跳过本次定时调度")
		} else {
			zlog.Warn("TaskDeleteHistoryInfo 执行失败", "error", err.Error())
		}
	}
}

// TaskHistoryDownload 删除老旧数据
func TaskHistoryDownload() {
	currentDir := utils.GetCurrentDir()
	downLoadDir := currentDir + "/download"
	// 判断备份目录是否存在，不存在则创建
	if _, err := os.Stat(downLoadDir); os.IsNotExist(err) {
		if err := os.MkdirAll(downLoadDir, os.ModePerm); err != nil {
			zlog.Error("创建下载目录失败:", err)
			return
		}
	}
	//处理老旧数据
	duration := 30 * time.Minute
	utils.DeleteOldFiles(downLoadDir, duration)
}
