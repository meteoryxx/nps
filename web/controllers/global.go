package controllers

import (
	"encoding/json"

	"ehang.io/nps/lib/file"
)

type GlobalController struct {
	BaseController
}

func (s *GlobalController) Index() {
	s.Data["menu"] = "global"
	s.SetInfo("global")
	s.display("global/index")

	global := file.GetDb().GetGlobal()
	if global == nil {
		return
	}
	// 三张名单以表格数据形式交给前端渲染（值 + 备注）
	s.Data["globalBlackIpList"] = AccessListToRows(global.BlackIpList)
	s.Data["globalWhiteIpList"] = AccessListToRows(global.WhiteIpList)
	s.Data["globalMacList"] = AccessListToRows(global.MacList)
	// 同时输出 JSON 字符串，供前端表格组件初始化
	s.Data["globalBlackIpListJson"] = accessListJson(global.BlackIpList)
	s.Data["globalWhiteIpListJson"] = accessListJson(global.WhiteIpList)
	s.Data["globalMacListJson"] = accessListJson(global.MacList)
	s.Data["globalPassword"] = global.GlobalPassword
}

// accessListJson 把名单序列化为 JSON 数组字符串，供模板直接嵌入 data-rows 属性
func accessListJson(list file.AccessList) string {
	if len(list) == 0 {
		return "[]"
	}
	b, err := json.Marshal(list)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// 保存全局配置
func (s *GlobalController) Save() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["menu"] = "global"
		s.SetInfo("save global")
		s.display()
		return
	}

	t := &file.Glob{
		// 名单参数含 JSON 结构，不能做 HTML 转义（会破坏引号），
		// 改用 GetString 取原始值，内部由 ParseAccessList 做严格格式校验
		BlackIpList:    ParseAccessList(s.GetString("globalBlackIpList"), AccessTypeIP),
		WhiteIpList:    ParseAccessList(s.GetString("globalWhiteIpList"), AccessTypeIP),
		MacList:        ParseAccessList(s.GetString("globalMacList"), AccessTypeMac),
		GlobalPassword: s.GetString("globalPassword"),
	}

	if err := file.GetDb().SaveGlobal(t); err != nil {
		s.AjaxErr(err.Error())
		return
	}
	s.AjaxOk("save success")
}

// Banlist 显示封禁列表页面
func (s *GlobalController) Banlist() {
	s.Data["menu"] = "global"
	s.SetInfo("banlist")
	s.display("global/banlist")
}

// GetBanlist 获取封禁列表数据
func (s *GlobalController) GetBanlist() {
	list := GetLoginBanList()
	s.Data["json"] = map[string]interface{}{
		"rows":  list,
		"total": len(list),
	}
	s.ServeJSON()
}

// Unbanall 清除所有封禁
func (s *GlobalController) Unbanall() {
	RemoveAllLoginBan()
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "all ban records cleared"}
	s.ServeJSON()
}

// BanClean 强制清理过期封禁
func (s *GlobalController) BanClean() {
	CleanBanRecord(true)
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "ban list cleaned"}
	s.ServeJSON()
}

// Unban 解除指定 key 的封禁
func (s *GlobalController) Unban() {
	key := s.GetString("key")
	if RemoveLoginBan(key) {
		s.Data["json"] = map[string]interface{}{"status": 1, "msg": "unban success"}
	} else {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "record not found"}
	}
	s.ServeJSON()
}