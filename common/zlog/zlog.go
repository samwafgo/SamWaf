package zlog

import (
	"fmt"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"gopkg.in/natefinch/lumberjack.v2"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
)

// 简单封装一下对 zap 日志库的使用
// 使用方式：
// zlog.Debug("hello", zap.String("name", "Kevin"), zap.Any("arbitraryObj", dummyObject))
// zlog.Info("hello", zap.String("name", "Kevin"), zap.Any("arbitraryObj", dummyObject))
// zlog.Warn("hello", zap.String("name", "Kevin"), zap.Any("arbitraryObj", dummyObject))
// logger 默认是 Nop 而非 nil：InitZLog 之前就打日志的代码路径（早期启动、
// 一次性 CLI 命令、单元测试）不该因为 nil 指针把进程打崩，丢几条早期日志即可。
// InitZLog 会把它换成真正的 logger。
var logger = zap.NewNop()

// baseCores 保存 InitZLog 创建的基础 cores，供 AddCore 重建时使用
var baseCores []zapcore.Core

// FileName 是落盘日志文件名（位于 logs/ 目录下），默认 "log.log"。
// 多进程场景（Supervisor + Worker 同一二进制两个进程）必须用不同文件名，
// 否则 lumberjack 滚动时 rename 会因文件被另一进程占用而失败（Windows 上尤甚）。
// 调用 InitZLog 之前按角色设置（如 Supervisor 设为 "supervisor.log"）。
var FileName = "log.log"

// InitZLog 初始化zlog
func InitZLog(debugEnable bool, outputFormat string) {
	encoderConfig := zap.NewProductionEncoderConfig()
	encoderConfig.EncodeTime = zapcore.ISO8601TimeEncoder
	var encoder zapcore.Encoder
	if outputFormat == "json" {
		encoder = zapcore.NewJSONEncoder(encoderConfig)
	} else { // 默认使用控制台格式
		consoleConfig := zap.NewDevelopmentEncoderConfig()
		consoleConfig.EncodeLevel = zapcore.CapitalColorLevelEncoder
		consoleConfig.EncodeTime = zapcore.TimeEncoderOfLayout("2006-01-02 15:04:05.000")
		encoder = zapcore.NewConsoleEncoder(consoleConfig)
	}
	fileWriteSyncer := getFileLogWriter()

	if debugEnable == true {
		baseCores = []zapcore.Core{
			zapcore.NewCore(encoder, zapcore.AddSync(os.Stdout), zapcore.DebugLevel),
			zapcore.NewCore(encoder, fileWriteSyncer, zapcore.DebugLevel),
		}
	} else {
		// zapcore.InfoLevel 为门槛（包含 Info/Warn/Error/Fatal），同一 fileWriteSyncer 只挂一个 core，避免 Error/Fatal 重复落盘。
		baseCores = []zapcore.Core{
			zapcore.NewCore(encoder, zapcore.AddSync(os.Stdout), zapcore.InfoLevel),
			zapcore.NewCore(encoder, fileWriteSyncer, zapcore.InfoLevel),
		}
	}

	logger = zap.New(zapcore.NewTee(baseCores...))
}

// AddCore 在现有 logger 上追加一个额外的 zapcore.Core（通常在 zlog 初始化之后调用）
// 追加后原有的所有 baseCores 依然保留，新 core 并联写入
func AddCore(extra zapcore.Core) {
	// baseCores 为空表示 InitZLog 还没跑过（logger 此时是 Nop），追加没有意义。
	if len(baseCores) == 0 || extra == nil {
		return
	}
	all := make([]zapcore.Core, 0, len(baseCores)+1)
	all = append(all, baseCores...)
	all = append(all, extra)
	logger = zap.New(zapcore.NewTee(all...))
}

func getFileLogWriter() (writeSyncer zapcore.WriteSyncer) {
	exeDir := ""
	// 检测环境变量是否存在
	envVar := "SamWafIDE"
	if _, exists := os.LookupEnv(envVar); exists {
		exeDir = "."
	} else {
		exePath, err := os.Executable()
		if err != nil {
			fmt.Printf("Samwaf GetCurrent Exe Error: %v\n", err)
			// 使用当前工作目录作为备选方案
			if wd, wdErr := os.Getwd(); wdErr == nil {
				exeDir = wd
			} else {
				exeDir = "."
			}
		} else {
			exeDir = filepath.Dir(exePath)
		}
	}

	// 确保logs目录存在
	logDir := filepath.Join(exeDir, "logs")
	if err := os.MkdirAll(logDir, 0755); err != nil {
		fmt.Printf("Samwaf Log Create logs error: %v\n", err)
		// 如果无法创建目录，使用临时目录
		logDir = os.TempDir()
	}

	logFile := filepath.Join(logDir, FileName)
	fmt.Printf("Samwaf Log Path: %s\n", logFile)

	// 使用 lumberjack 实现 log rotate
	lumberJackLogger := &lumberjack.Logger{
		Filename:   logFile,
		MaxSize:    100,
		MaxBackups: 60,
		MaxAge:     1,
		Compress:   false,
	}

	return zapcore.AddSync(lumberJackLogger)
}

func InfoCall(message string, fields ...zap.Field) {
	if !logger.Core().Enabled(zapcore.InfoLevel) {
		return
	}
	message = localizeServerLog(maskServerLogSecretsInText(message))
	fields = append(sanitizeZapFields(fields), getCallerInfoForLog()...)
	logger.Info(message, fields...)
}

// normalizeLogArgs 将变长日志参数中的 error 转为字符串，避免 zap.Any 走 JSON 序列化时把无导出字段的 error 打成 {}。
func normalizeLogArgs(inter []interface{}) []interface{} {
	if len(inter) == 0 {
		return inter
	}
	var out []interface{}
	for i, v := range inter {
		err, ok := v.(error)
		if !ok {
			continue
		}
		if out == nil {
			out = make([]interface{}, len(inter))
			copy(out, inter)
		}
		rv := reflect.ValueOf(err)
		if rv.Kind() == reflect.Ptr && rv.IsNil() {
			out[i] = "<nil>"
		} else {
			out[i] = err.Error()
		}
	}
	if out != nil {
		return out
	}
	return inter
}

func Info(message string, inter ...interface{}) {
	if !logger.Core().Enabled(zapcore.InfoLevel) {
		return
	}
	message = localizeServerLog(maskServerLogSecretsInText(message))
	fields := append([]zap.Field{zap.String("pid", strconv.Itoa(os.Getpid()))}, zap.Any("info", prepareLogInter(inter)))
	logger.Info(message, fields...)
}

func DebugCall(message string, fields ...zap.Field) {
	if !logger.Core().Enabled(zapcore.DebugLevel) {
		return
	}
	message = localizeServerLog(maskServerLogSecretsInText(message))
	fields = append(sanitizeZapFields(fields), getCallerInfoForLog()...)
	logger.Debug(message, fields...)
}
func Debug(message string, inter ...interface{}) {
	if !logger.Core().Enabled(zapcore.DebugLevel) {
		return
	}
	message = localizeServerLog(maskServerLogSecretsInText(message))
	fields := append([]zap.Field{zap.String("pid", strconv.Itoa(os.Getpid()))}, zap.Any("debug", prepareLogInter(inter)))
	logger.Debug(message, fields...)
}

func ErrorCall(message string, fields ...zap.Field) {
	if !logger.Core().Enabled(zapcore.ErrorLevel) {
		return
	}
	message = localizeServerLog(maskServerLogSecretsInText(message))
	fields = append(sanitizeZapFields(fields), getCallerInfoForLog()...)
	logger.Error(message, fields...)
}
func Error(message string, inter ...interface{}) {
	if !logger.Core().Enabled(zapcore.ErrorLevel) {
		return
	}
	message = localizeServerLog(maskServerLogSecretsInText(message))
	fields := append([]zap.Field{zap.String("pid", strconv.Itoa(os.Getpid()))}, zap.Any("err", prepareLogInter(inter)))
	logger.Error(message, fields...)
}

func WarnCall(message string, fields ...zap.Field) {
	if !logger.Core().Enabled(zapcore.WarnLevel) {
		return
	}
	message = localizeServerLog(maskServerLogSecretsInText(message))
	fields = append(sanitizeZapFields(fields), getCallerInfoForLog()...)
	logger.Warn(message, fields...)
}

// WarnFields 记录带结构化字段的警告。
func WarnFields(message string, fields ...zap.Field) {
	if !logger.Core().Enabled(zapcore.WarnLevel) {
		return
	}
	message = localizeServerLog(maskServerLogSecretsInText(message))
	fields = sanitizeZapFields(fields)
	logger.Warn(message, fields...)
}

func Warn(message string, inter ...interface{}) {
	if !logger.Core().Enabled(zapcore.WarnLevel) {
		return
	}
	message = localizeServerLog(maskServerLogSecretsInText(message))
	fields := append([]zap.Field{zap.String("pid", strconv.Itoa(os.Getpid()))}, zap.Any("warn", prepareLogInter(inter)))
	logger.Warn(message, fields...)
}

func getCallerInfoForLog() (callerFields []zap.Field) {

	pc, file, line, ok := runtime.Caller(2) // 回溯两层，拿到写日志的业务函数的信息
	if !ok {
		return
	}
	funcName := runtime.FuncForPC(pc).Name()
	funcName = path.Base(funcName) //Base函数返回路径的最后一个元素，只保留函数名

	callerFields = append(callerFields, zap.String("func", funcName), zap.String("file", file), zap.Int("line", line))
	return
}
