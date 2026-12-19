/**
 * nps-flowchart.js - 隧道流量图表（无外部依赖，原生 Canvas 折线/柱状图）
 *
 * 用法：NpsFlowChart.render(canvasId, 'weekly'|'monthly', taskId, summaryElId)
 * 数据源：GET {base}/flowstat/weekly|monthly?id=<taskId>
 */
(function (global) {
    'use strict'

    var BASE = (window.nps && window.nps.web_base_url) || ''

    function fmtBytes(n) {
        if (!n || n <= 0) return '0 B'
        var units = ['B', 'KB', 'MB', 'GB', 'TB']
        var i = 0
        while (n >= 1024 && i < units.length - 1) { n /= 1024; i++ }
        return n.toFixed(n >= 100 || i === 0 ? 0 : 1) + ' ' + units[i]
    }

    function fmtTime(bucketSec, bucketSize, lang) {
        var d = new Date(bucketSec * 1000)
        if (bucketSize >= 86400) {
            return (d.getMonth() + 1) + '/' + d.getDate()
        }
        return (d.getMonth() + 1) + '/' + d.getDate() + ' ' + ('0' + d.getHours()).slice(-2) + ':00'
    }

    /**
     * 渲染图表
     */
    function render(canvasId, range, taskId, summaryId) {
        var canvas = document.getElementById(canvasId)
        if (!canvas) return
        var url = BASE + '/flowstat/' + range + (taskId ? '?id=' + taskId : '')
        fetch(url, { credentials: 'same-origin' })
            .then(function (r) { return r.json() })
            .then(function (res) {
                if (!res || res.status !== 1 || !res.data) {
                    drawMessage(canvas, 'load failed')
                    return
                }
                draw(canvas, res.data)
                if (summaryId) {
                    var el = document.getElementById(summaryId)
                    if (el) {
                        var d = res.data
                        el.textContent = 'Total: IN ' + fmtBytes(d.total.in) + ' / OUT ' + fmtBytes(d.total.out)
                    }
                }
            })
            .catch(function () { drawMessage(canvas, 'load error') })
    }

    function drawMessage(canvas, msg) {
        var ctx = canvas.getContext('2d')
        canvas.width = canvas.offsetWidth || 800
        canvas.height = canvas.offsetHeight || 320
        ctx.clearRect(0, 0, canvas.width, canvas.height)
        ctx.fillStyle = '#999'
        ctx.font = '14px sans-serif'
        ctx.textAlign = 'center'
        ctx.fillText(msg, canvas.width / 2, canvas.height / 2)
    }

    /**
     * 绘制堆叠柱状图（入口绿色+出口红色，中文习惯涨跌配色不适用流量，采用常规绿/红）
     */
    function draw(canvas, data) {
        var box = canvas.parentElement
        canvas.width = box.clientWidth || 800
        canvas.height = box.clientHeight || 320
        var ctx = canvas.getContext('2d')
        var W = canvas.width, H = canvas.height
        ctx.clearRect(0, 0, W, H)

        var isDark = document.documentElement.getAttribute('data-nps-theme') === 'dark'
        var axisColor = isDark ? '#667' : '#ccc'
        var textColor = isDark ? '#aaa' : '#666'
        var gridColor = isDark ? '#333' : '#eee'

        var points = data.points || []
        // 填补空洞：让 x 轴连续
        var step = data.bucket || 3600
        var series = []
        if (points.length > 0) {
            var start = points[0].h, end = points[points.length - 1].h
            var map = {}
            points.forEach(function (p) { map[p.h] = p })
            for (var t = start; t <= end; t += step) {
                var p = map[t] || { h: t, in: 0, out: 0 }
                series.push(p)
            }
        }

        var padL = 60, padR = 16, padT = 16, padB = 34
        var plotW = W - padL - padR, plotH = H - padT - padB

        if (series.length === 0) {
            ctx.fillStyle = textColor
            ctx.font = '13px sans-serif'
            ctx.textAlign = 'center'
            ctx.fillText('No traffic data in this period', W / 2, H / 2)
            return
        }

        // 最大值（in+out 堆叠）
        var maxV = 0
        series.forEach(function (p) { if (p.in + p.out > maxV) maxV = p.in + p.out })
        if (maxV <= 0) maxV = 1
        // 取整到好看的刻度
        var mag = Math.pow(10, Math.floor(Math.log(maxV) / Math.LN10))
        maxV = Math.ceil(maxV / mag) * mag
        if (maxV <= 0) maxV = 1

        // Y 轴网格与刻度
        ctx.font = '11px sans-serif'
        for (var g = 0; g <= 4; g++) {
            var vy = padT + plotH - plotH * g / 4
            ctx.strokeStyle = gridColor
            ctx.beginPath()
            ctx.moveTo(padL, vy); ctx.lineTo(W - padR, vy); ctx.stroke()
            ctx.fillStyle = textColor
            ctx.textAlign = 'right'
            ctx.fillText(fmtBytes(maxV * g / 4), padL - 6, vy + 4)
        }

        // 柱子
        var n = series.length
        var slot = plotW / n
        var barW = Math.max(1, Math.min(slot * 0.7, 24))
        var inColor = '#4a9e5c', outColor = '#d0604f'
        series.forEach(function (p, i) {
            var x = padL + slot * i + (slot - barW) / 2
            var hIn = plotH * (p.in / maxV)
            var hOut = plotH * (p.out / maxV)
            // 入口（下段）
            if (p.in > 0) {
                ctx.fillStyle = inColor
                ctx.fillRect(x, padT + plotH - hIn, barW, hIn)
            }
            // 出口（上段）
            if (p.out > 0) {
                ctx.fillStyle = outColor
                ctx.fillRect(x, padT + plotH - hIn - hOut, barW, hOut)
            }
        })

        // X 轴标签（最多 ~10 个）
        ctx.fillStyle = textColor
        ctx.textAlign = 'center'
        var labelEvery = Math.ceil(n / 10)
        for (var i2 = 0; i2 < n; i2 += labelEvery) {
            var x2 = padL + slot * i2 + slot / 2
            ctx.fillText(fmtTime(series[i2].h, step), x2, H - 12)
        }

        // 图例
        var legendY = padT + 2
        ctx.fillStyle = inColor; ctx.fillRect(W - padR - 130, legendY, 10, 10)
        ctx.fillStyle = textColor; ctx.textAlign = 'left'
        ctx.fillText('IN', W - padR - 116, legendY + 9)
        ctx.fillStyle = outColor; ctx.fillRect(W - padR - 80, legendY, 10, 10)
        ctx.fillStyle = textColor
        ctx.fillText('OUT', W - padR - 66, legendY + 9)
    }

    global.NpsFlowChart = { render: render, fmtBytes: fmtBytes }
})(window)
