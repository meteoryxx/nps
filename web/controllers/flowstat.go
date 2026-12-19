package controllers

import (
	"time"

	"ehang.io/nps/lib/file"
)

// FlowStatController 隧道流量时序统计 API
// GET /flowstat/weekly?id=3   某隧道近 7 天，按小时聚合（168 点）
// GET /flowstat/monthly?id=3  某隧道近 30 天，按天聚合（30 点）
// GET /flowstat/weekly        全部隧道汇总
type FlowStatController struct {
	BaseController
}

func (s *FlowStatController) prepareAuth() bool {
	if s.GetSession("auth") == true {
		return true
	}
	s.Data["json"] = map[string]interface{}{"status": 0, "msg": "unauthorized"}
	s.ServeJSON()
	return false
}

func (s *FlowStatController) Weekly() {
	if !s.prepareAuth() {
		return
	}
	s.serve(time.Now().UTC().AddDate(0, 0, -7), 3600)
}

func (s *FlowStatController) Monthly() {
	if !s.prepareAuth() {
		return
	}
	s.serve(time.Now().UTC().AddDate(0, 0, -30), 86400)
}

func (s *FlowStatController) serve(since time.Time, bucketSec int64) {
	taskId := s.GetIntNoErr("id")
	res := file.GetFlowStatManager().QueryFlow(taskId, since, bucketSec)
	s.Data["json"] = map[string]interface{}{
		"status": 1,
		"data":   res,
	}
	s.ServeJSON()
}
