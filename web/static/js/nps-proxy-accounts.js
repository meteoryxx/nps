/* 服务端出网代理：账号表格编辑器（新增/编辑隧道页共用） */
(function () {
    var $tbody = $('#proxyAccountsTable tbody');
    if (!$tbody.length) { return; }

    function pad(n) { return (n < 10 ? '0' : '') + n; }

    function epochToLocal(epoch) {
        if (!epoch) { return ''; }
        var d = new Date(epoch * 1000);
        return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes());
    }

    function localToEpoch(v) {
        if (!v) { return 0; }
        var t = Date.parse(v);
        if (isNaN(t)) { return 0; }
        return Math.floor(t / 1000);
    }

    function bytesToMB(b) {
        if (!b) { return ''; }
        return Math.round(b / 1048576);
    }

    function mbToBytes(v) {
        var n = parseFloat(v);
        if (isNaN(n) || n <= 0) { return 0; }
        return Math.round(n * 1048576);
    }

    function esc(s) {
        return String(s == null ? '' : s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    }

    function addRow(a) {
        a = a || {};
        var id = parseInt(a.id || 0, 10) || 0;
        var html = '<tr data-id="' + id + '">' +
            '<td><input class="form-control input-sm pa-user" type="text" value="' + esc(a.username) + '" placeholder="账号"></td>' +
            '<td><input class="form-control input-sm pa-pass" type="password" value="" placeholder="' + (id ? '留空=不改' : '必填') + '" autocomplete="new-password"></td>' +
            '<td style="text-align:center;"><input type="checkbox" class="pa-enabled" ' + (a.enabled === false ? '' : 'checked') + '></td>' +
            '<td><input class="form-control input-sm pa-expire" type="datetime-local" value="' + epochToLocal(a.expire_at) + '"></td>' +
            '<td><input class="form-control input-sm pa-flow" type="number" min="0" value="' + bytesToMB(a.flow_limit) + '" placeholder="不限"></td>' +
            '<td><input class="form-control input-sm pa-conn" type="number" min="0" value="' + (a.max_conn || '') + '" placeholder="不限"></td>' +
            '<td><input class="form-control input-sm pa-qps" type="number" min="0" value="' + (a.qps || '') + '" placeholder="不限"></td>' +
            '<td><input class="form-control input-sm pa-remark" type="text" value="' + esc(a.remark) + '"></td>' +
            '<td><button type="button" class="btn btn-xs btn-danger pa-del" title="删除"><i class="fa fa-trash"></i></button></td>' +
            '</tr>';
        $tbody.append(html);
    }

    var initial = [];
    try { initial = JSON.parse($('#proxyAccountsData').attr('data-accounts') || '[]'); } catch (e) { initial = []; }
    if (!initial.length) { initial = []; }
    for (var i = 0; i < initial.length; i++) { addRow(initial[i]); }

    $('#proxyAccountAdd').on('click', function () { addRow({ enabled: true }); });

    $tbody.on('click', '.pa-del', function () { $(this).closest('tr').remove(); });

    // 提交前把表格序列化成 JSON 放进隐藏字段
    window.collectProxyAccounts = function () {
        var out = [];
        $tbody.find('tr').each(function () {
            var $tr = $(this);
            out.push({
                id: parseInt($tr.attr('data-id') || 0, 10) || 0,
                username: $.trim($tr.find('.pa-user').val()),
                password: $tr.find('.pa-pass').val() || '',
                enabled: $tr.find('.pa-enabled').is(':checked'),
                expire_at: localToEpoch($tr.find('.pa-expire').val()),
                flow_limit: mbToBytes($tr.find('.pa-flow').val()),
                max_conn: parseInt($tr.find('.pa-conn').val(), 10) || 0,
                qps: parseInt($tr.find('.pa-qps').val(), 10) || 0,
                remark: $.trim($tr.find('.pa-remark').val())
            });
        });
        $('#proxy_accounts').val(JSON.stringify(out));
        return true;
    };
})();
