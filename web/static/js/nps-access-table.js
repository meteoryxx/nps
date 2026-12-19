/* ============================================================
   NPS 管理后台 — 名单表格管理组件
   用于管理 IP / MAC 名单，支持每行备注
   用法：
     <div class="nps-access-table"
          data-name="globalWhiteIpList"
          data-type="ip"
          data-rows='[{"value":"10.0.0.1","remark":"办公网"}]'>
     </div>
   ============================================================ */
(function ($) {
  'use strict';

  var TYPE_IP = 'ip';
  var TYPE_MAC = 'mac';

  function normalizeMac(mac) {
    var raw = String(mac).trim().toLowerCase()
      .replace(/:/g, '').replace(/-/g, '').replace(/\./g, '').replace(/\s/g, '');
    if (raw.length !== 12 || !/^[0-9a-f]{12}$/.test(raw)) { return null; }
    var out = '';
    for (var i = 0; i < 12; i += 2) {
      if (i > 0) { out += ':'; }
      out += raw.substr(i, 2);
    }
    return out;
  }

  function normalizeIp(ip) {
    var v = String(ip).trim();
    if (!v) { return null; }
    if (v.indexOf(':') > -1) {
      return /^[0-9a-fA-F:]+$/.test(v) ? v.toLowerCase() : null;
    }
    var m = v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) { return null; }
    for (var i = 1; i <= 4; i++) {
      var n = parseInt(m[i], 10);
      if (isNaN(n) || n > 255) { return null; }
    }
    return v;
  }

  function AccessTable(root, options) {
    this.root = $(root);
    this.opts = $.extend({ type: TYPE_IP, name: '', rows: [] }, options || {});
    this.rows = [];
    this.init();
  }

  AccessTable.prototype.init = function () {
    var self = this;

    // 初始数据
    var initial = this.opts.rows || [];
    if (typeof initial === 'string') {
      try { initial = JSON.parse(initial); } catch (e) { initial = []; }
    }
    $.each(initial, function (i, r) {
      if (typeof r === 'string') {
        self.rows.push({ value: r, remark: '', valid: true });
      } else if (r && r.value !== undefined) {
        self.rows.push({ value: r.value, remark: r.remark || '', valid: true });
      }
    });

    this.render();

    // 新增行
    this.root.on('click', '.nps-at-add', function () {
      self.addRow();
    });

    // 删除行
    this.root.on('click', '.nps-at-del', function () {
      var idx = parseInt($(this).closest('tr').attr('data-index'), 10);
      self.rows.splice(idx, 1);
      self.render();
      self.sync();
    });

    // 输入即时校验
    this.root.on('input', '.nps-at-value', function () {
      var $tr = $(this).closest('tr');
      var idx = parseInt($tr.attr('data-index'), 10);
      var raw = $(this).val();
      var normalized = self.opts.type === TYPE_MAC ? normalizeMac(raw) : normalizeIp(raw);
      self.rows[idx].valid = normalized !== null && raw.trim() !== '';
      self.rows[idx].value = raw;
      $tr.toggleClass('nps-at-invalid', !self.rows[idx].valid);
      self.sync();
    });

    this.root.on('input', '.nps-at-remark', function () {
      var $tr = $(this).closest('tr');
      var idx = parseInt($tr.attr('data-index'), 10);
      self.rows[idx].remark = $(this).val();
      self.sync();
    });

    // 回车跳到下一行的值输入框
    this.root.on('keydown', '.nps-at-value', function (e) {
      if (e.keyCode === 13) {
        e.preventDefault();
        var $tr = $(this).closest('tr');
        var idx = parseInt($tr.attr('data-index'), 10);
        var $next = self.root.find('tr[data-index="' + (idx + 1) + '"] .nps-at-value');
        if ($next.length) { $next.focus(); }
        else { self.addRow(true); }
      }
    });
  };

  AccessTable.prototype.addRow = function (focus) {
    this.rows.push({ value: '', remark: '', valid: false });
    this.render();
    this.sync();
    if (focus) {
      var last = this.root.find('tr[data-index="' + (this.rows.length - 1) + '"] .nps-at-value');
      if (last.length) { last.focus(); }
    }
  };

  AccessTable.prototype.render = function () {
    var self = this;
    var type = this.opts.type;
    var isMac = type === TYPE_MAC;
    var valueLabel = isMac ? 'MAC 地址' : 'IP 地址';

    var html = '<table class="nps-at-table"><thead><tr>' +
      '<th class="nps-at-idx">#</th>' +
      '<th>' + valueLabel + '</th>' +
      '<th>备注</th>' +
      '<th class="nps-at-act"></th>' +
      '</tr></thead><tbody>';

    if (!this.rows.length) {
      html += '<tr class="nps-at-empty"><td colspan="4">' +
        (isMac ? '暂无MAC记录，点击下方按钮添加' : '暂无IP记录，点击下方按钮添加') +
        '</td></tr>';
    }

    $.each(this.rows, function (i, r) {
      var cls = 'nps-at-row';
      if (!r.valid) { cls += ' nps-at-invalid'; }
      html += '<tr class="' + cls + '" data-index="' + i + '">' +
        '<td class="nps-at-idx">' + (i + 1) + '</td>' +
        '<td><input type="text" class="form-control nps-at-value" value="' +
          escapeAttr(r.value) + '" placeholder="' +
          (isMac ? 'aa:bb:cc:dd:ee:ff' : '10.0.0.1') + '"></td>' +
        '<td><input type="text" class="form-control nps-at-remark" value="' +
          escapeAttr(r.remark) + '" placeholder="备注说明（可选）"></td>' +
        '<td class="nps-at-act"><button type="button" class="nps-at-del" title="删除">' +
          '<i class="fa fa-trash"></i></button></td>' +
        '</tr>';
    });

    html += '</tbody></table>' +
      '<div class="nps-at-toolbar">' +
      '<button type="button" class="btn btn-sm btn-outline-primary nps-at-add">' +
      '<i class="fa fa-plus"></i> 添加一行</button>' +
      '<span class="nps-at-count">共 <b>' + this.rows.length + '</b> 条</span>' +
      '</div>';

    this.root.html(html);
  };

  function escapeAttr(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/"/g, '&quot;')
      .replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  // sync 把数据同步到隐藏域，格式为 JSON 数组 [[值,备注],...]
  AccessTable.prototype.sync = function () {
    var payload = [];
    for (var i = 0; i < this.rows.length; i++) {
      var r = this.rows[i];
      if (r.valid) {
        var v = this.opts.type === TYPE_MAC ? normalizeMac(r.value) : normalizeIp(r.value);
        if (v) { payload.push([v, r.remark || '']); }
      }
    }
    var $hidden = this.root.find('input.nps-at-hidden');
    if (!$hidden.length) {
      $hidden = $('<input type="hidden" class="nps-at-hidden">');
      this.root.after($hidden);
    }
    $hidden.attr('name', this.opts.name).val(JSON.stringify(payload));

    // 更新计数
    this.root.find('.nps-at-count b').text(this.rows.length);
  };

  function initAll(scope) {
    $(scope || document).find('.nps-access-table').each(function () {
      if ($(this).data('npsAtInit')) { return; }
      $(this).data('npsAtInit', true);
      var rows = $(this).attr('data-rows');
      var inst = new AccessTable(this, {
        type: $(this).attr('data-type') || TYPE_IP,
        name: $(this).attr('data-name') || '',
        rows: rows || []
      });
      $(this).data('npsAtInstance', inst);
      inst.sync();
    });
  }

  window.NpsAccessTable = {
    init: initAll,
    instance: function (el) { return $(el).data('npsAtInstance'); }
  };

  // renderAccessList 把名单渲染为带备注的可读文本，供列表页展示。
  // 入参可以是新的对象数组 [{value,remark}] 或旧的字符串数组。
  window.renderAccessList = function (list) {
    if (!list || !list.length) { return '-'; }
    var html = '';
    for (var i = 0; i < list.length; i++) {
      var item = list[i];
      var v, r;
      if (typeof item === 'string') {
        v = item; r = '';
      } else {
        v = item.value || ''; r = item.remark || '';
      }
      if (!v) { continue; }
      html += '<div><code>' + $('<span>').text(v).html() + '</code>';
      if (r) {
        html += ' <span class="nps-al-remark">' + $('<span>').text(r).html() + '</span>';
      }
      html += '</div>';
    }
    return html || '-';
  };

  $(function () { initAll(document); });

})(jQuery);
