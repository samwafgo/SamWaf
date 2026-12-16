package innerbean

// WafHttpContextData 上下文信息
type WafHttpContextData struct {
	Weblog   *WebLog
	HostCode string
	IsGRPC   bool
}
