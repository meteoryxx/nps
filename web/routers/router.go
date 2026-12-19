package routers

import (
	"ehang.io/nps/web/controllers"
	"github.com/astaxie/beego"
	"github.com/astaxie/beego/context"
)

func Init() {
	web_base_url := beego.AppConfig.String("web_base_url")
	// 登录入口路径：/login/<entry>，entry 可通过 nps.conf 的 web_login_entry 自定义（默认 meteor）
	loginEntryPath := "/login/" + controllers.LoginEntry()
	if len(web_base_url) > 0 {
		ns := beego.NewNamespace(web_base_url,
			beego.NSRouter("/", &controllers.IndexController{}, "*:Root"),
			beego.NSAutoRouter(&controllers.IndexController{}),
			beego.NSRouter("/index/portcheck", &controllers.IndexController{}, "*:PortCheck"),
			beego.NSRouter(loginEntryPath, &controllers.LoginController{}, "*:Meteor"),
			beego.NSRouter("/login/verify", &controllers.LoginController{}, "*:Verify"),
			beego.NSRouter("/login/register", &controllers.LoginController{}, "*:Register"),
			beego.NSRouter("/login/out", &controllers.LoginController{}, "*:Out"),
			beego.NSAutoRouter(&controllers.ClientController{}),
			beego.NSAutoRouter(&controllers.AuthController{}),
			beego.NSAutoRouter(&controllers.GlobalController{}),
			beego.NSRouter("/global/banlist", &controllers.GlobalController{}, "*:Banlist"),
			beego.NSRouter("/global/getbanlist", &controllers.GlobalController{}, "*:GetBanlist"),
			beego.NSRouter("/global/unbanall", &controllers.GlobalController{}, "post:Unbanall"),
			beego.NSRouter("/global/banclean", &controllers.GlobalController{}, "post:BanClean"),
			beego.NSRouter("/global/unban", &controllers.GlobalController{}, "post:Unban"),
			beego.NSAutoRouter(&controllers.MacController{}),
			beego.NSAutoRouter(&controllers.FlowStatController{}),
			beego.NSCond(func(ctx *context.Context) bool {
				return ctx.Input.Query("token") != ""
			}),
		)
		beego.AddNamespace(ns)
	} else {
		beego.Router("/", &controllers.IndexController{}, "*:Root")
		beego.AutoRouter(&controllers.IndexController{})
		beego.Router("/index/portcheck", &controllers.IndexController{}, "*:PortCheck")
		beego.Router(loginEntryPath, &controllers.LoginController{}, "*:Meteor")
		beego.Router("/login/verify", &controllers.LoginController{}, "*:Verify")
		beego.Router("/login/register", &controllers.LoginController{}, "*:Register")
		beego.Router("/login/out", &controllers.LoginController{}, "*:Out")
		beego.AutoRouter(&controllers.ClientController{})
		beego.AutoRouter(&controllers.AuthController{})
		beego.AutoRouter(&controllers.GlobalController{})
		beego.Router("/global/banlist", &controllers.GlobalController{}, "*:Banlist")
		beego.Router("/global/getbanlist", &controllers.GlobalController{}, "*:GetBanlist")
		beego.Router("/global/unbanall", &controllers.GlobalController{}, "post:Unbanall")
		beego.Router("/global/banclean", &controllers.GlobalController{}, "post:BanClean")
		beego.Router("/global/unban", &controllers.GlobalController{}, "post:Unban")
		beego.AutoRouter(&controllers.MacController{})
		beego.AutoRouter(&controllers.FlowStatController{})

		beego.Router("/index/togglebypass", &controllers.IndexController{}, "post:ToggleBypassStatus")         // 添加新路由
		beego.Router("/index/togglehostbypass", &controllers.IndexController{}, "post:ToggleHostBypassStatus") // 添加新路由

		// Global Authentication Route
		beego.Router("/nps_global_auth", &controllers.AuthController{}, "*:GlobalAuth")
		beego.Router("/pass", &controllers.AuthController{}, "*:GlobalAuth")

	}
}
