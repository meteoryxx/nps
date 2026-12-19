package file

import (
	"ehang.io/nps/lib/common"
)

// NewLocalhostClient 构造「本机 (NPS服务器)」虚拟客户端（仅存在于内存，不落盘）。
//
// 注意：Rate 必须为 nil。非 nil 的零值 *rate.Rate 会让 rateConn.Get 永远等不到额度；
// nil Rate 在 rate.NewRateConn 中是合法的（不限速）。仅在 UI 列表渲染需要展示 Rate 时，
// 由调用方自行补一个展示用的 &rate.Rate{}。
func NewLocalhostClient() *Client {
	return &Client{
		Id:        common.LOCALHOST_CLIENT_ID,
		Remark:    "本机 (NPS服务器)",
		VerifyKey: "localhost",
		Status:    true,
		IsConnect: true,
		NoStore:   true,
		Cnf:       new(Config),
		Flow:      new(Flow),
		Rate:      nil,
	}
}
