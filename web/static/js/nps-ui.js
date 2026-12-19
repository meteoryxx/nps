/* NPS 管理后台 — 轻量交互增强（无依赖）
 * 1. 配置表单「未保存修改」提示
 * 2. 密码输入框显示/隐藏切换（.nps-input-eye）
 */
(function ($) {
    'use strict';

    function markDirty(el) {
        var $form = $(el).closest('form');
        if (!$form.length) { return; }
        $form.find('.nps-save-bar .nps-dirty, [data-nps-dirty-hint]').addClass('is-on');
    }

    // 表单内任意输入 / 名单增删都视为有未保存修改
    $(document).on('input change',
        'form.nps-form input, form.nps-form select, form.nps-form textarea, ' +
        'form#globalForm input, form#globalForm select, form#globalForm textarea',
        function () {
            markDirty(this);
        });

    $(document).on('click', 'form .nps-at-add, form .nps-at-del', function () {
        markDirty(this);
    });

    // 密码显示 / 隐藏
    $(document).on('click', '.nps-input-eye', function () {
        var $btn = $(this);
        var $input = $btn.closest('.nps-input-wrap').find('input').first();
        if (!$input.length) { return; }
        var isPwd = $input.attr('type') === 'password';
        $input.attr('type', isPwd ? 'text' : 'password');
        $btn.find('i').toggleClass('fa-eye', !isPwd).toggleClass('fa-eye-slash', isPwd);
    });
})(jQuery);
