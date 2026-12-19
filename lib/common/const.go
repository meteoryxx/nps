package common

const (
	CONN_DATA_SEQ     = "*#*" //Separator
	VERIFY_EER        = "vkey"
	VERIFY_SUCCESS    = "sucs"
	WORK_MAIN         = "main"
	WORK_CHAN         = "chan"
	WORK_CONFIG       = "conf"
	WORK_REGISTER     = "rgst"
	WORK_SECRET       = "sert"
	WORK_FILE         = "file"
	WORK_P2P          = "p2pm"
	WORK_P2P_VISITOR  = "p2pv"
	WORK_P2P_PROVIDER = "p2pp"
	WORK_P2P_CONNECT  = "p2pc"
	WORK_P2P_SUCCESS  = "p2ps"
	WORK_P2P_END      = "p2pe"
	WORK_P2P_LAST     = "p2pl"
	WORK_STATUS       = "stus"
	RES_MSG           = "msg0"
	RES_CLOSE         = "clse"
	NEW_UDP_CONN      = "udpc" //p2p udp conn
	// REPORT_LOCAL_IP: server requests client local/private IPs on WORK_MAIN.
	// New clients reply with WriteLenContent; old clients ignore the flag (server times out).
	REPORT_LOCAL_IP   = "rlip"
	NEW_TASK          = "task"
	NEW_CONF          = "conf"
	NEW_HOST          = "host"
	NEW_MAC           = "macs" //客户端上报本机MAC地址（flag 固定4字节）
	VERIFY_MAC_OK     = "mok1" //服务端确认已接收MAC
	VERIFY_MAC_EER    = "mce1" //服务端拒绝：MAC不在白名单
	// VERIFY_MAC_REQ 服务端在握手验证成功后返回的「需要上报 MAC」标志（4字节）。
	//
	// 设计要点：该标志「占用」原本 VERIFY_SUCCESS("sucs") 的位置，即服务端
	// 要么回 sucs、要么回 macq，二者互斥且长度相同，绝不追加额外字节。
	// 因此：
	//   - 新版客户端 → 旧服务端：旧服务端只回 sucs，客户端不上报 MAC，正常工作
	//   - 旧客户端 → 新服务端：旧客户端只认 VERIFY_EER("vkey")，收到 macq 时
	//     同样认为验证通过（macq != vkey），也不会上报 MAC，正常工作
	// 这样双向兼容，且不会在连接流中留下任何多余的字节。
	VERIFY_MAC_REQ = "macq"
	// MAC 白名单功能开关（服务端配置项 mac_white_list_enable）
	// 关闭时服务端完全不参与 MAC 流程：不下发 MAC 上报请求、不校验、
	// 不回复任何 MAC 相关标志帧，握手字节流与引入该特性之前完全一致。
	// 开启后客户端上报的 MAC 才会被校验。
	MAC_WHITE_LIST_ENABLE_KEY = "mac_white_list_enable"
	CONN_TCP          = "tcp"
	CONN_UDP          = "udp"
	CONN_TEST         = "TST"
	// 本机客户端特殊ID
	LOCALHOST_CLIENT_ID = -1 // 表示NPS服务器本机的特殊客户端ID
	UnauthorizedBytes   = `HTTP/1.1 401 Unauthorized
Content-Type: text/plain; charset=utf-8
WWW-Authenticate: Basic realm="easyProxy"

401 Unauthorized`
	// ProxyAuthRequiredBytes is the challenge for HTTP forward proxy Basic auth (RFC 7235).
	// Clients expect 407 + Proxy-Authenticate, not 401 + WWW-Authenticate.
	ProxyAuthRequiredBytes = "HTTP/1.1 407 Proxy Authentication Required\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"Proxy-Authenticate: Basic realm=\"nps\"\r\n" +
		"\r\n" +
		"407 Proxy Authentication Required"
	ConnectionFailBytes = `HTTP/1.1 404 Not Found

`
)
