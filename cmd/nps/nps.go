package main

import (
	"ehang.io/nps/bridge"
	"ehang.io/nps/lib/daemon"
	"flag"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"ehang.io/nps/lib/apitoken"
	"ehang.io/nps/lib/audit"
	"ehang.io/nps/lib/certmgr"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/install"
	"ehang.io/nps/lib/stats"
	"ehang.io/nps/lib/version"
	"ehang.io/nps/server"
	"ehang.io/nps/server/connection"
	"ehang.io/nps/server/tool"
	"ehang.io/nps/web/controllers"
	"ehang.io/nps/web/routers"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/crypt"
	"github.com/astaxie/beego"
	"github.com/astaxie/beego/logs"

	"github.com/kardianos/service"
)

var (
	level    string
	ver      = flag.Bool("version", false, "show current version")
	confPath = flag.String("conf_path", "", "set current confPath")
	gen2fa   = flag.Bool("gen2fa", false, "generate a new 2FA secret and QR code")
	get2fa   = flag.String("get2fa", "", "show current 2FA code for the given secret")
)

func main() {

	flag.Parse()
	// init log
	if *ver {
		common.PrintVersion()
		return
	}

	// 2FA 工具命令
	if *gen2fa {
		crypt.PrintTOTPSecret()
		return
	}
	if *get2fa != "" {
		crypt.PrintTOTPCode(*get2fa)
		return
	}

	// *confPath why get null value ?
	for _, v := range os.Args[1:] {
		switch v {
		case "install", "start", "stop", "uninstall", "restart":
			continue
		}
		if strings.Contains(v, "-conf_path=") {
			common.ConfPath = strings.Replace(v, "-conf_path=", "", -1)
		}
	}

	if err := beego.LoadAppConfig("ini", filepath.Join(common.GetRunPath(), "conf", "nps.conf")); err != nil {
		log.Fatalln("load config file error", err.Error())
	}

	// 必须在 nps.conf 加载之后初始化，才能读到 global_auth_ip_ttl_hours 等配置项
	server.InitGlobalIpAuthCache()

	common.InitPProfFromFile()
	if level = beego.AppConfig.String("log_level"); level == "" {
		level = "7"
	}
	logs.Reset()
	logs.EnableFuncCallDepth(true)
	logs.SetLogFuncCallDepth(3)
	logPath := beego.AppConfig.String("log_path")
	if logPath == "" {
		logPath = common.GetLogPath()
	}
	if common.IsWindows() {
		logPath = strings.Replace(logPath, "\\", "\\\\", -1)
	}
	// init service
	options := make(service.KeyValue)
	svcConfig := &service.Config{
		Name:        "Nps",
		DisplayName: "nps内网穿透代理服务器",
		Description: "一款轻量级、功能强大的内网穿透代理服务器。支持tcp、udp流量转发，支持内网http代理、内网socks5代理，同时支持snappy压缩、站点保护、加密传输、多路复用、header修改等。支持web图形化管理，集成多用户模式。",
		Option:      options,
	}

	bridge.ServerTlsEnable = beego.AppConfig.DefaultBool("tls_enable", false)
	wsPort, _ := beego.AppConfig.Int("ws_bridge_port")
	bridge.ServerWsEnable = wsPort > 0
	wssPort, _ := beego.AppConfig.Int("wss_bridge_port")
	bridge.ServerWssEnable = wssPort > 0
	// MAC 白名单功能开关，默认关闭。
	// 关闭时服务端不参与 MAC 流程（不校验、不回复 MAC 标志帧），
	// 对旧版客户端与新版客户端均无影响；开启后才会下发 MAC 上报请求并校验。
	bridge.ServerMacWhiteListEnable = beego.AppConfig.DefaultBool(common.MAC_WHITE_LIST_ENABLE_KEY, false)

	for _, v := range os.Args[1:] {
		switch v {
		case "install", "start", "stop", "uninstall", "restart":
			continue
		}
		svcConfig.Arguments = append(svcConfig.Arguments, v)
	}

	svcConfig.Arguments = append(svcConfig.Arguments, "service")
	if len(os.Args) > 1 && os.Args[1] == "service" {
		_ = logs.SetLogger(logs.AdapterFile, `{"level":`+level+`,"filename":"`+logPath+`","daily":false,"maxlines":100000,"color":true}`)
	} else {
		_ = logs.SetLogger(logs.AdapterConsole, `{"level":`+level+`,"color":true}`)
	}
	if !common.IsWindows() {
		svcConfig.Dependencies = []string{
			"Requires=network.target",
			"After=network-online.target syslog.target"}
		svcConfig.Option["SystemdScript"] = install.SystemdScript
		svcConfig.Option["SysvScript"] = install.SysvScript
	}
	prg := &nps{}
	prg.exit = make(chan struct{})
	s, err := service.New(prg, svcConfig)
	if err != nil {
		logs.Error(err, "service function disabled")
		run()
		// run without service
		wg := sync.WaitGroup{}
		wg.Add(1)
		wg.Wait()
		return
	}

	if len(os.Args) > 1 && os.Args[1] != "service" {
		switch os.Args[1] {
		case "reload":
			daemon.InitDaemon("nps", common.GetRunPath(), common.GetTmpPath())
			return
		case "install":
			// uninstall before
			_ = service.Control(s, "stop")
			_ = service.Control(s, "uninstall")

			binPath := install.InstallNps()
			svcConfig.Executable = binPath
			s, err := service.New(prg, svcConfig)
			if err != nil {
				logs.Error(err)
				return
			}
			err = service.Control(s, os.Args[1])
			if err != nil {
				logs.Error("Valid actions: %q\n%s", service.ControlAction, err.Error())
			}
			if service.Platform() == "unix-systemv" {
				logs.Info("unix-systemv service")
				confPath := "/etc/init.d/" + svcConfig.Name
				os.Symlink(confPath, "/etc/rc.d/S90"+svcConfig.Name)
				os.Symlink(confPath, "/etc/rc.d/K02"+svcConfig.Name)
			}
			return
		case "start", "restart", "stop":
			if service.Platform() == "unix-systemv" {
				logs.Info("unix-systemv service")
				cmd := exec.Command("/etc/init.d/"+svcConfig.Name, os.Args[1])
				err := cmd.Run()
				if err != nil {
					logs.Error(err)
				}
				return
			}
			err := service.Control(s, os.Args[1])
			if err != nil {
				logs.Error("Valid actions: %q\n%s", service.ControlAction, err.Error())
			}
			return
		case "uninstall":
			err := service.Control(s, os.Args[1])
			if err != nil {
				logs.Error("Valid actions: %q\n%s", service.ControlAction, err.Error())
			}
			if service.Platform() == "unix-systemv" {
				logs.Info("unix-systemv service")
				os.Remove("/etc/rc.d/S90" + svcConfig.Name)
				os.Remove("/etc/rc.d/K02" + svcConfig.Name)
			}
			return
		case "update":
			install.UpdateNps()
			return
			//default:
			//	logs.Error("command is not support")
			//	return
		}
	}

	_ = s.Run()
}

type nps struct {
	exit chan struct{}
}

func (p *nps) Start(s service.Service) error {
	_, _ = s.Status()
	go p.run()
	return nil
}
func (p *nps) Stop(s service.Service) error {
	_, _ = s.Status()
	close(p.exit)
	if service.Interactive() {
		os.Exit(0)
	}
	return nil
}

func (p *nps) run() error {
	defer func() {
		if err := recover(); err != nil {
			const size = 64 << 10
			buf := make([]byte, size)
			buf = buf[:runtime.Stack(buf, false)]
			logs.Warning("nps: panic serving %v: %v\n%s", err, string(buf))
		}
	}()
	run()
	select {
	case <-p.exit:
		logs.Warning("stop...")
	}
	return nil
}

func run() {
	// 证书管理：加载托管证书并在后台检查自动续签
	certmgr.GetManager()
	certmgr.StartRenewLoop()
	// 访问统计（内存聚合 + 周期落盘）、审计日志与 API Token（惰性加载，启动时预热）
	stats.GetManager()
	audit.GetLogger()
	apitoken.GetManager()
	routers.Init()
	controllers.InitLogin()
	task := &file.Tunnel{
		Mode: "webServer",
	}
	bridgePort, err := beego.AppConfig.Int("bridge_port")
	if err != nil {
		logs.Error("Getting bridge_port error", err)
		os.Exit(0)
	}

	logs.Info("the config path is:" + common.GetRunPath())
	logs.Info("the version of server is %s ,allow client core version to be %s,tls enable is %t", version.VERSION, version.GetVersion(), bridge.ServerTlsEnable)
	// 静态资源缓存版本：按文件内容哈希自动生成，避免人工维护 ?v= 参数漏改
	// 导致浏览器缓存旧文件（表现为前端 Missing language string 等问题）
	registerStaticVersionFunc()
	// RSA 登录加密密钥（存于 conf 目录，重启后公钥不变）
	crypt.SetRsaKeyPath(filepath.Join(common.GetRunPath(), "conf", "web_rsa.key"))
	_ = crypt.InitRSAKey()
	connection.InitConnectionService()
	//crypt.InitTls(filepath.Join(common.GetRunPath(), "conf", "server.pem"), filepath.Join(common.GetRunPath(), "conf", "server.key"))
	crypt.InitTls()
	tool.InitAllowPort()
	tool.StartSystemInfo()
	timeout, err := beego.AppConfig.Int("disconnect_timeout")
	if err != nil {
		timeout = 60
	}
	go server.StartNewServer(bridgePort, task, beego.AppConfig.String("bridge_type"), timeout)
}

// registerStaticVersionFunc 注册模板函数 static_ver，用于生成静态资源的缓存版本号。
//
// 模板用法：{{ static_ver "static/page/languages.xml" }}
// 返回值形如 a1b2c3d4e5f6，内容不变则不变，内容一变即失效，
// 从而彻底避免「改了文件但忘了改 ?v= 导致浏览器用旧缓存」的问题。
func registerStaticVersionFunc() {
	webRoot := filepath.Join(common.GetRunPath(), "web")
	beego.AddFuncMap("static_ver", func(filePath string) string {
		return common.StaticVersion(webRoot, filePath)
	})
}
