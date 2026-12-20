package file

// global settings
type Glob struct {
	BlackIpList    AccessList `json:"black_ip_list"`   // 全局黑名单IP列表
	WhiteIpList    AccessList `json:"white_ip_list"`   // 全局白名单IP列表
	MacList        AccessList `json:"mac_list"`        // 全局MAC白名单（客户端MAC在上报后校验）
	GlobalPassword string     `json:"global_password"` // 全局访问密码
	ServerUrl      string     `json:"server_url"`      // 服务地址（客户端命令/隧道访问地址显示，兼容上游 v0.26.28）
	// AutoWhitelistClientIP 开启后，客户端（npc）连接上线时其来源 IP 自动加入全局 IP 白名单
	AutoWhitelistClientIP bool `json:"auto_whitelist_client_ip"`
	// ID 计数器持久化：NoStore 隧道（npc 配置生成）等临时对象每次分配
	// 的 ID 不落 tasks.json，重启后若不持久化计数器会导致 ID 复用/漂移，
	// 使流量统计等按 ID 关联的历史数据失联
	TaskIncreaseId   int32 `json:"task_increase_id"`   // 已分配的最大任务ID
	ClientIncreaseId int32 `json:"client_increase_id"` // 已分配的最大客户端ID
	HostIncreaseId   int32 `json:"host_increase_id"`   // 已分配的最大Host ID
}
