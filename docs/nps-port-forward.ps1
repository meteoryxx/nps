param(
    [int]$ListenPort = 18081,
    [string]$TargetHost = '172.28.90.49',
    [int]$TargetPort = 8090
)

# NPS WSL 端口转发（用户态，无需管理员权限）
# 作用：把 Windows 的 127.0.0.1:18081 转发到 WSL 内的 nps Web 管理端口，
#       这样即使 WSL IP 变化也只需改 TargetHost，且不经过任何代理。

$ErrorActionPreference = 'Stop'

Write-Host "启动端口转发: 127.0.0.1:$ListenPort -> ${TargetHost}:$TargetPort" -ForegroundColor Cyan

$listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $ListenPort)
$listener.Start()
Write-Host "已监听 127.0.0.1:$ListenPort，按 Ctrl+C 停止" -ForegroundColor Green

try {
    while ($true) {
        $client = $listener.AcceptTcpClient()
        $target = $null
        try {
            $target = New-Object System.Net.Sockets.TcpClient
            $target.Connect($TargetHost, $TargetPort)

            $clientStream = $client.GetStream()
            $targetStream = $target.GetStream()

            # 双向转发
            $t1 = $clientStream.CopyToAsync($targetStream)
            $t2 = $targetStream.CopyToAsync($clientStream)
            [System.Threading.Tasks.Task]::WaitAny($t1, $t2) | Out-Null
        }
        catch {
            Write-Host "连接处理异常: $($_.Exception.Message)" -ForegroundColor Yellow
        }
        finally {
            if ($target) { $target.Close() }
            $client.Close()
        }
    }
}
finally {
    $listener.Stop()
}
