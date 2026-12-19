/* NPS 明暗主题切换
 * 默认跟随系统 prefers-color-scheme，手动切换后存入 localStorage */
(function () {
    var KEY = 'nps_theme';
    var DARK = 'dark-mode';

    function applyTheme() {
        var pref = localStorage.getItem(KEY);
        var dark;
        if (pref === DARK) {
            dark = true;
        } else if (pref === 'light') {
            dark = false;
        } else {
            // 跟随系统
            dark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
        }
        if (dark) {
            document.documentElement.setAttribute('theme', DARK);
        } else {
            document.documentElement.removeAttribute('theme');
        }
        // 更新按钮图标
        var btn = document.getElementById('npsThemeToggle');
        if (btn) {
            var icon = btn.querySelector('i');
            if (icon) {
                icon.className = dark ? 'fa fa-sun fa-lg' : 'fa fa-moon fa-lg';
            }
        }
    }

    function toggleTheme() {
        var dark = document.documentElement.getAttribute('theme') === DARK;
        localStorage.setItem(KEY, dark ? 'light' : DARK);
        applyTheme();
    }

    // 尽早应用，避免闪烁（防 FOUC）
    applyTheme();

    document.addEventListener('DOMContentLoaded', function () {
        var btn = document.getElementById('npsThemeToggle');
        if (btn) {
            btn.addEventListener('click', toggleTheme);
            btn.style.display = '';
            applyTheme();
        }
        // 若系统主题变化且用户未手动设置，跟随系统
        if (window.matchMedia) {
            try {
                window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', function (e) {
                    if (!localStorage.getItem(KEY)) {
                        applyTheme();
                    }
                });
            } catch (e) { /* 老浏览器忽略 */ }
        }
    });

    // 暴露给其他脚本
    window.npsToggleTheme = toggleTheme;
})();
