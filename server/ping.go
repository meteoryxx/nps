package server

import (
	"time"

	"ehang.io/nps/lib/conn"
	"github.com/astaxie/beego/logs"
)

// PingClient 测量到指定客户端的连接往返时延（毫秒）。
// 通过向客户端发起一次链接请求并计时实现；失败返回 -1。
func PingClient(id int, addr string) int {
	if id <= 0 {
		return -1
	}
	link := conn.NewLink("ping", "", false, false, addr, false)
	start := time.Now()
	target, err := Bridge.SendLinkInfo(id, link, nil)
	if err != nil {
		logs.Warn("ping client id %d error %v", id, err)
		return -1
	}
	rtt := int(time.Since(start).Milliseconds())
	_ = target.Close()
	return rtt
}
