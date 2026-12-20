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
			beego.NSAutoRouter(&controllers.CertController{}),
			beego.NSAutoRouter(&controllers.NotifyController{}),
			beego.NSAutoRouter(&controllers.StatsController{}),
			beego.NSAutoRouter(&controllers.SystemController{}),
			beego.NSAutoRouter(&controllers.ProxyAccountController{}),
			beego.NSAutoRouter(&controllers.ClientPortController{}),
			// 开放接口（仅 API Token 鉴权）
			beego.NSRouter("/api/spec", &controllers.APIController{}, "get:Spec"),
			beego.NSRouter("/api/clients", &controllers.APIController{}, "get:Clients"),
			beego.NSRouter("/api/client/create", &controllers.APIController{}, "post:ClientCreate"),
			beego.NSRouter("/api/client/update", &controllers.APIController{}, "post:ClientUpdate"),
			beego.NSRouter("/api/client/status", &controllers.APIController{}, "post:ClientStatus"),
			beego.NSRouter("/api/client/delete", &controllers.APIController{}, "post:ClientDelete"),
			beego.NSRouter("/api/tunnels", &controllers.APIController{}, "get:Tunnels"),
			beego.NSRouter("/api/tunnel/create", &controllers.APIController{}, "post:TunnelCreate"),
			beego.NSRouter("/api/tunnel/update", &controllers.APIController{}, "post:TunnelUpdate"),
			beego.NSRouter("/api/tunnel/start", &controllers.APIController{}, "post:TunnelStart"),
			beego.NSRouter("/api/tunnel/stop", &controllers.APIController{}, "post:TunnelStop"),
			beego.NSRouter("/api/tunnel/delete", &controllers.APIController{}, "post:TunnelDelete"),
			beego.NSRouter("/api/hosts", &controllers.APIController{}, "get:Hosts"),
			beego.NSRouter("/api/host/create", &controllers.APIController{}, "post:HostCreate"),
			beego.NSRouter("/api/host/update", &controllers.APIController{}, "post:HostUpdate"),
			beego.NSRouter("/api/host/delete", &controllers.APIController{}, "post:HostDelete"),
			beego.NSRouter("/api/proxy/info", &controllers.APIController{}, "get:ProxyInfo"),
			beego.NSRouter("/api/proxy/accounts", &controllers.APIController{}, "get:ProxyAccounts"),
			beego.NSRouter("/api/proxy/account/save", &controllers.APIController{}, "post:ProxyAccountSave"),
			beego.NSRouter("/api/proxy/account/delete", &controllers.APIController{}, "post:ProxyAccountDelete"),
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
		beego.AutoRouter(&controllers.CertController{})
		beego.AutoRouter(&controllers.NotifyController{})
		beego.AutoRouter(&controllers.StatsController{})
		beego.AutoRouter(&controllers.SystemController{})
		beego.AutoRouter(&controllers.ProxyAccountController{})
		beego.AutoRouter(&controllers.ClientPortController{})

		// 开放接口（仅 API Token 鉴权）
		beego.Router("/api/spec", &controllers.APIController{}, "get:Spec")
		beego.Router("/api/clients", &controllers.APIController{}, "get:Clients")
		beego.Router("/api/client/create", &controllers.APIController{}, "post:ClientCreate")
		beego.Router("/api/client/update", &controllers.APIController{}, "post:ClientUpdate")
		beego.Router("/api/client/status", &controllers.APIController{}, "post:ClientStatus")
		beego.Router("/api/client/delete", &controllers.APIController{}, "post:ClientDelete")
		beego.Router("/api/tunnels", &controllers.APIController{}, "get:Tunnels")
		beego.Router("/api/tunnel/create", &controllers.APIController{}, "post:TunnelCreate")
		beego.Router("/api/tunnel/update", &controllers.APIController{}, "post:TunnelUpdate")
		beego.Router("/api/tunnel/start", &controllers.APIController{}, "post:TunnelStart")
		beego.Router("/api/tunnel/stop", &controllers.APIController{}, "post:TunnelStop")
		beego.Router("/api/tunnel/delete", &controllers.APIController{}, "post:TunnelDelete")
		beego.Router("/api/hosts", &controllers.APIController{}, "get:Hosts")
		beego.Router("/api/host/create", &controllers.APIController{}, "post:HostCreate")
		beego.Router("/api/host/update", &controllers.APIController{}, "post:HostUpdate")
		beego.Router("/api/host/delete", &controllers.APIController{}, "post:HostDelete")
		beego.Router("/api/proxy/info", &controllers.APIController{}, "get:ProxyInfo")
		beego.Router("/api/proxy/accounts", &controllers.APIController{}, "get:ProxyAccounts")
		beego.Router("/api/proxy/account/save", &controllers.APIController{}, "post:ProxyAccountSave")
		beego.Router("/api/proxy/account/delete", &controllers.APIController{}, "post:ProxyAccountDelete")

		beego.Router("/index/togglebypass", &controllers.IndexController{}, "post:ToggleBypassStatus")         // 添加新路由
		beego.Router("/index/togglehostbypass", &controllers.IndexController{}, "post:ToggleHostBypassStatus") // 添加新路由

		// Global Authentication Route
		beego.Router("/nps_global_auth", &controllers.AuthController{}, "*:GlobalAuth")
		beego.Router("/pass", &controllers.AuthController{}, "*:GlobalAuth")

	}
}
