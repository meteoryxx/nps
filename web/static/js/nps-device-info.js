/* ============================================================
   NPS 管理后台 — 当前设备信息（MAC 地址）
   登录后自动探测当前访问设备的 MAC 地址并展示。
   注意：HTTP 协议不携带 MAC，服务端通过操作系统邻居表(ARP)反查，
         因此仅对同一局域网内的访问者可准确获取。
   ============================================================ */
(function ($) {
  'use strict';

  var cache = null;        // 缓存探测结果，避免重复请求
  var loading = false;
  var pending = null;      // 进行中的请求

  function base() {
    return (window.nps && window.nps.web_base_url) ? window.nps.web_base_url : '';
  }

  // buildPanel 构建设备信息面板 DOM
  function buildPanel() {
    var $panel = $('#npsDevicePanel');
    if ($panel.length) { return $panel; }

    $panel = $(
      '<div class="nps-device-panel" id="npsDevicePanel">' +
        '<div class="nps-device-head">' +
          '<span><i class="fa fa-desktop"></i><span langtag="word-currentdevice"></span></span>' +
          '<button type="button" class="nps-device-close" title="关闭">&times;</button>' +
        '</div>' +
        '<div class="nps-device-body">' +
          '<div class="nps-device-row">' +
            '<span class="nps-device-key" langtag="word-deviceip"></span>' +
            '<span class="nps-device-val" id="npsDeviceIp">-</span>' +
          '</div>' +
          '<div class="nps-device-row">' +
            '<span class="nps-device-key" langtag="word-device-mac"></span>' +
            '<span class="nps-device-val" id="npsDeviceMac">-</span>' +
          '</div>' +
          '<div class="nps-device-row">' +
            '<span class="nps-device-key" langtag="word-server-mac"></span>' +
            '<span class="nps-device-val" id="npsServerMac">-</span>' +
          '</div>' +
        '</div>' +
      '</div>'
    );
    $('body').append($panel);

    // 面板是动态创建的，语言包异步加载完成后需要立即补上多语言文本
    applyLang($panel);

    $panel.on('click', '.nps-device-close', function () {
      $panel.removeClass('is-open');
    });

    // 点击页面其他地方自动关闭
    $(document).on('click', function (e) {
      if (!$(e.target).closest('#npsDevicePanel, .nps-device-trigger').length) {
        $panel.removeClass('is-open');
      }
    });

    return $panel;
  }

  // applyLang 为指定的 DOM 子树应用多语言文本
  function applyLang(scope) {
    if (!window.languages || !window.languages['content']) { return; }
    var content = window.languages['content'];
    var cur = window.languages['current'] || window.languages['default'];
    $(scope).find('[langtag]').each(function () {
      var idx = $(this).attr('langtag');
      var str = content[idx.toLowerCase()];
      if ($.type(str) === 'object' && str !== null) {
        str = str[cur] || str[window.languages['default']];
      }
      if ($.type(str) === 'string') { $(this).text(str); }
    });
  }

  // render 把数据渲染到面板
  function render(data) {
    var $panel = buildPanel();
    $('#npsDeviceIp').text(data.ip || '-');
    if (data.mac) {
      $('#npsDeviceMac').html('<code>' + escapeHtml(data.mac) + '</code>');
    } else {
      $('#npsDeviceMac')
        .removeClass('is-unavailable')
        .addClass('is-unavailable')
        .text(data.msg || '无法获取');
    }
    // 语言包可能尚未加载完成，这里再补一次
    applyLang($panel);
    return $panel;
  }

  function escapeHtml(s) {
    return $('<span>').text(s == null ? '' : s).html();
  }

  // lookup 探测当前设备信息，始终返回 Promise
  function lookup(force) {
    if (cache && !force) {
      return $.Deferred().resolve(cache).promise();
    }
    if (loading && pending) {
      // 已有请求在进行中，复用同一个 deferred
      return pending.promise();
    }
    loading = true;

    var deferred = $.Deferred();
    pending = deferred.promise();
    $.ajax({
      type: 'GET',
      url: base() + '/mac/lookup',
      dataType: 'json',
      success: function (res) {
        cache = res || {};
        deferred.resolve(cache);
      },
      error: function () {
        cache = { status: 0, msg: '请求失败' };
        deferred.resolve(cache);
      },
      complete: function () {
        loading = false;
        pending = null;
      }
    });
    return deferred.promise();
  }

  // fetchServerMac 获取服务端本机 MAC
  function fetchServerMac() {
    return $.ajax({
      type: 'GET',
      url: base() + '/mac/self',
      dataType: 'json'
    });
  }

  // init 初始化：绑定触发按钮并自动探测
  function init() {
    var $trigger = $('#npsDeviceTrigger');
    if (!$trigger.length) { return; }

    $trigger.on('click', function (e) {
      e.stopPropagation();
      var $panel = $('#npsDevicePanel');
      if ($panel.length && $panel.hasClass('is-open')) {
        $panel.removeClass('is-open');
        return;
      }
      lookup(true).always(function (res) {
        // 面板可能尚未创建，render() 内部会创建，这里需重新获取引用
        var $p = render(res || {});
        fetchServerMac().done(function (r) {
          if (r && r.mac) {
            $('#npsServerMac').html('<code>' + escapeHtml(r.mac) + '</code>');
          } else {
            $('#npsServerMac').addClass('is-unavailable').text('-');
          }
        });
        $p.addClass('is-open');
      });
    });

    // 登录后自动探测一次，并把 MAC 显示在按钮上
    lookup().done(function (res) {
      if (res && res.mac) {
        $('.nps-device-trigger-mac').text(res.mac);
      }
    });
  }

  window.NpsDeviceInfo = {
    init: init,
    lookup: lookup,
    refresh: function () { return lookup(true); }
  };

  $(function () { init(); });

  // 语言包异步加载完成后，为动态创建的面板补上多语言文本
  $(document).on('setLangDone', function () {
    applyLang($('#npsDevicePanel'));
  });

})(jQuery);
