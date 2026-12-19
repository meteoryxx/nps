package controllers

import (
	"ehang.io/nps/lib/common"
	"github.com/astaxie/beego/logs"
)

// MacController 提供 MAC 地址相关的查询能力
type MacController struct {
	BaseController
}

// Lookup 根据访问者IP反查其MAC地址。
//
// 说明：HTTP协议本身不携带MAC，服务端只能通过操作系统的邻居表(ARP表)
// 反查同一二层网络内的设备MAC。经过路由器/NAT的连接只能查到网关MAC，
// 无法得到真实来源主机的MAC。
func (s *MacController) Lookup() {
	data := make(map[string]interface{})
	ip := common.GetIpByAddr(s.Ctx.Request.RemoteAddr)

	mac, err := common.LookupMacByIP(ip)
	if err != nil {
		logs.Warn("lookup mac for ip %s error: %s", ip, err.Error())
		data["status"] = 0
		data["msg"] = "读取邻居表失败: " + err.Error()
		s.Data["json"] = data
		s.ServeJSON()
		return
	}

	data["status"] = 1
	data["ip"] = ip
	data["mac"] = mac
	if mac == "" {
		// 查不到时明确说明原因，避免前端误判为"该设备没有MAC"
		data["msg"] = "无法获取该设备的MAC地址（可能经过路由器/NAT，或设备不在同一局域网内）"
		data["reason"] = "not_found"
	} else {
		data["msg"] = "success"
	}
	s.Data["json"] = data
	s.ServeJSON()
}

// Self 获取服务端本机的MAC地址
func (s *MacController) Self() {
	data := make(map[string]interface{})
	mac := common.GetMacAddress()
	data["status"] = 1
	data["mac"] = mac
	if mac == "" {
		data["msg"] = "无法获取本机MAC地址"
	}
	s.Data["json"] = data
	s.ServeJSON()
}
