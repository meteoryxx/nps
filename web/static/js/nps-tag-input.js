/* ============================================================
   NPS 管理后台 — 白名单标签输入组件
   支持 IP / MAC 两种类型，自动校验、归一化、去重
   用法：
     <div class="nps-tag-input" data-name="globalMacList" data-type="mac">
       <ul class="nps-tag-list"></ul>
       <input class="nps-tag-input-field" type="text" placeholder="...">
     </div>
   ============================================================ */
(function ($) {
  'use strict';

  var TYPE_IP = 'ip';
  var TYPE_MAC = 'mac';

  function normalizeMac(mac) {
    var raw = String(mac).trim().toLowerCase()
      .replace(/:/g, '').replace(/-/g, '').replace(/\./g, '').replace(/\s/g, '');
    if (raw.length !== 12 || !/^[0-9a-f]{12}$/.test(raw)) {
      return null;
    }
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
    // 支持 IPv4 与 IPv6 的基本合法性检查
    if (v.indexOf(':') > -1) {
      return /^[0-9a-fA-F:]+$/.test(v) ? v.toLowerCase() : null;
    }
    var m = v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) { return null; }
    for (var i = 1; i <= 4; i++) {
      var n = parseInt(m[i], 10);
      if (isNaN(n) || n < 0 || n > 255) { return null; }
    }
    return v;
  }

  function TagInput(root, options) {
    this.root = $(root);
    this.opts = $.extend({ type: TYPE_IP, name: '', placeholder: '' }, options || {});
    this.list = this.root.find('.nps-tag-list');
    this.field = this.root.find('.nps-tag-input-field');
    this.items = [];
    this.init();
  }

  TagInput.prototype.init = function () {
    var self = this;

    if (this.opts.name && !this.field.attr('name')) {
      this.field.attr('name', this.opts.name);
    }

    // 占位符跟随国际化语言包
    this.placeholderLangtag = this.field.attr('langtag');
    this.basePlaceholder = this.field.attr('placeholder') || '';
    if (this.placeholderLangtag) {
      this.field.removeAttr('langtag'); // 避免被通用 setLang 覆写为纯文本
      this.applyPlaceholder();
    }

    // 初始值：从 textarea 或 data-value 读取
    var initial = this.root.attr('data-value') || '';
    var legacy = this.root.data('legacy');
    if (legacy) {
      var $legacy = $(legacy);
      if ($legacy.length) {
        initial = $legacy.val() || '';
        // 同步到隐藏域
        $legacy.attr('name', this.opts.name || $legacy.attr('name'));
        $legacy.addClass('nps-legacy-source');
      }
    }
    if (initial) {
      $.each(String(initial).split(/[\r\n,]/), function (i, v) {
        self.add(v, true);
      });
    }

    // 点击容器聚焦输入框
    this.root.on('click', function (e) {
      if ($(e.target).is('.nps-tag-remove')) { return; }
      self.field.focus();
    });

    // 回车 / 逗号 / 空格 / 粘贴分隔符 -> 添加
    this.field.on('keydown', function (e) {
      if (e.keyCode === 13 || e.keyCode === 188) {
        e.preventDefault();
        self.add(self.field.val());
        self.field.val('');
      } else if (e.keyCode === 8 && self.field.val() === '' && self.items.length) {
        // 退格删除最后一个
        self.remove(self.items.length - 1);
      }
    });

    this.field.on('blur', function () {
      if (self.field.val()) {
        self.add(self.field.val());
        self.field.val('');
      }
    });

    // 粘贴多个值
    this.field.on('paste', function (e) {
      var text = (e.originalEvent.clipboardData || window.clipboardData).getData('text');
      if (text && /[\r\n,]/.test(text)) {
        e.preventDefault();
        $.each(text.split(/[\r\n,]/), function (i, v) {
          self.add(v);
        });
      }
    });

    // 删除按钮
    this.list.on('click', '.nps-tag-remove', function () {
      var $tag = $(this).closest('.nps-tag');
      self.remove(parseInt($tag.attr('data-index'), 10));
    });

    this.sync();
  };

  TagInput.prototype.add = function (raw, silent) {
    var value = String(raw == null ? '' : raw).trim();
    if (!value) { return false; }

    var normalized, type;
    if (this.opts.type === TYPE_MAC) {
      normalized = normalizeMac(value);
      type = TYPE_MAC;
    } else {
      normalized = normalizeIp(value);
      type = TYPE_IP;
    }

    if (normalized === null) {
      // 非法值：以红色删除线样式展示，方便用户发现
      if (this.exists(raw)) { return false; }
      this.items.push({ raw: value, normalized: value, valid: false, type: type });
      this.render();
      this.sync();
      return false;
    }

    if (this.exists(normalized)) { return false; }

    this.items.push({ raw: value, normalized: normalized, valid: true, type: type });
    this.render();
    this.sync();
    return true;
  };

  TagInput.prototype.exists = function (value) {
    var v = String(value).trim();
    for (var i = 0; i < this.items.length; i++) {
      if (this.items[i].normalized === v || this.items[i].raw === v) {
        return true;
      }
    }
    return false;
  };

  TagInput.prototype.remove = function (index) {
    if (index < 0 || index >= this.items.length) { return; }
    this.items.splice(index, 1);
    this.render();
    this.sync();
  };

  TagInput.prototype.render = function () {
    var self = this;
    this.list.empty();
    $.each(this.items, function (i, item) {
      var cls = 'nps-tag';
      if (!item.valid) {
        cls += ' nps-tag-invalid';
      } else {
        cls += ' nps-tag-' + item.type;
      }
      $('<li>')
        .addClass(cls)
        .attr('data-index', i)
        .attr('title', item.valid ? item.normalized : '格式无效：' + item.raw)
        .text(item.valid ? item.normalized : item.raw)
        .append('<button type="button" class="nps-tag-remove" title="移除">&times;</button>')
        .appendTo(self.list);
    });
    //已有标签时，占位符只用于提示"可继续添加"，避免与标签内容视觉重叠
    this.togglePlaceholder();
  };

  // togglePlaceholder 依据当前标签数量切换占位符文案
  TagInput.prototype.togglePlaceholder = function () {
    var base = this.basePlaceholder || '';
    if (!base) { return; }
    if (this.items.length > 0) {
      this.field.attr('placeholder', this.opts.type === TYPE_MAC ? '继续添加 MAC 地址…' : '继续添加 IP 地址…');
    } else {
      this.field.attr('placeholder', base);
    }
  };

  // 同步到隐藏域，供表单提交
  TagInput.prototype.sync = function () {
    var vals = [];
    for (var i = 0; i < this.items.length; i++) {
      vals.push(this.items[i].normalized);
    }
    var $hidden = this.root.find('input.nps-tag-hidden');
    if (!$hidden.length) {
      $hidden = $('<input type="hidden" class="nps-tag-hidden">');
      this.root.after($hidden);
    }
    $hidden.attr('name', this.opts.name).val(vals.join('\r\n'));

    // 同步 legacy textarea（若有）
    var $legacy = this.root.data('legacy');
    if ($legacy) {
      $(legacy).val(vals.join('\r\n'));
    }

    // 更新计数提示
    var $count = this.root.parent().find('.nps-tag-count');
    if ($count.length) {
      $count.text(vals.length);
    }
  };

  TagInput.prototype.getValues = function () {
    return this.items.filter(function (i) { return i.valid; })
      .map(function (i) { return i.normalized; });
  };

  // 根据当前语言设置占位符
  TagInput.prototype.applyPlaceholder = function () {
    if (!this.placeholderLangtag) { return; }
    var content = (window.languages && window.languages['content']) || {};
    var str = content[this.placeholderLangtag.toLowerCase()];
    if ($.type(str) === 'object' && str !== null) {
      var cur = (window.languages['current'] || window.languages['default']);
      str = str[cur] || str[window.languages['default']];
    }
    if ($.type(str) === 'string') {
      this.basePlaceholder = str;
      this.togglePlaceholder();
    }
  };

  // 初始化所有带 nps-tag-input 的容器
  function initAll(scope) {
    $(scope || document).find('.nps-tag-input').each(function () {
      if ($(this).data('npsTagInit')) { return; }
      $(this).data('npsTagInit', true);
      var inst = new TagInput(this, {
        type: $(this).attr('data-type') || TYPE_IP,
        name: $(this).attr('data-name') || ''
      });
      $(this).data('npsTagInstance', inst);
    });
  }

  // 供外部（如列表页）调用：渲染 MAC 列表
  function renderMacList(macs) {
    if (!macs) { return '<span class="text-muted">-</span>'; }
    if (!Array.isArray(macs)) { macs = [macs]; }
    if (!macs.length) { return '<span class="text-muted">-</span>'; }
    var html = '<div class="nps-mac-list">';
    $.each(macs, function (i, m) {
      html += '<code>' + $('<span>').text(m).html() + '</code>';
    });
    return html + '</div>';
  }

  window.NpsTagInput = {
    init: initAll,
    instance: function (el) { return $(el).data('npsTagInstance'); },
    renderMacList: renderMacList,
    normalizeMac: normalizeMac
  };

  $(function () {
    initAll(document);
  });

  // language.js 异步加载语言后需重渲染 placeholder
  $(document).on('setLangDone', function () {
    initAll(document);
    $('.nps-tag-input').each(function () {
      var inst = $(this).data('npsTagInstance');
      if (inst && inst.applyPlaceholder) { inst.applyPlaceholder(); }
    });
  });

})(jQuery);
