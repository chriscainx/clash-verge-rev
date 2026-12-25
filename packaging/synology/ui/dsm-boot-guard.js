// External same-origin boot watchdog for Synology DSM 7.2+ (compliant with DSM CSP `script-src 'self'`).
// Prevents `#initial-loading-overlay` (`#2e303d`) from ever trapping the window on a blank screen,
// and displays live diagnostics if static bundle loading or CGI backend startup encounters an issue.
(function () {
  var bootErrors = [];

  window.addEventListener('error', function (ev) {
    var msg = ev && (ev.message || (ev.target && ev.target.src ? 'Failed loading ' + ev.target.src : 'Script error'));
    if (msg) bootErrors.push(String(msg));
  }, true);

  window.addEventListener('unhandledrejection', function (ev) {
    var reason = ev && ev.reason;
    var msg = reason instanceof Error ? reason.message : String(reason || 'Unhandled promise rejection');
    bootErrors.push(msg);
  });

  // Show a subtle loading status after 700ms so cold NAS startups never look frozen
  window.setTimeout(function () {
    var overlay = document.getElementById('initial-loading-overlay');
    if (!overlay || overlay.dataset.hidden === 'true') return;
    overlay.style.display = 'flex';
    overlay.style.flexDirection = 'column';
    overlay.style.alignItems = 'center';
    overlay.style.justifyContent = 'center';
    overlay.style.fontFamily = '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif';
    overlay.style.gap = '10px';
    var label = document.createElement('div');
    label.style.fontSize = '13px';
    label.style.opacity = '0.75';
    label.textContent = '正在加载 Clash Verge 控制台...';
    overlay.appendChild(label);
  }, 700);

  // Hard 4.5s watchdog: guarantee `#initial-loading-overlay` clears and surface diagnostics if `#root` failed to mount
  window.setTimeout(function () {
    var overlay = document.getElementById('initial-loading-overlay');
    var root = document.getElementById('root');
    if (overlay && overlay.dataset.hidden !== 'true') {
      overlay.dataset.hidden = 'true';
      window.setTimeout(function () {
        if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      }, 220);
    }

    if (root && root.children.length === 0) {
      fetch('./api.cgi?_p=%2Fhealth', { credentials: 'same-origin', cache: 'no-store' })
        .then(function (r) { return r.text().then(function (t) { return { status: r.headers.get('X-Verge-Status') || r.status, body: t }; }); })
        .catch(function (e) { return { status: 'ERR', body: String(e) }; })
        .then(function (probe) {
          if (root.children.length > 0) return;
          var panel = document.createElement('div');
          panel.style.cssText = 'padding:28px;max-width:680px;margin:40px auto;border-radius:10px;background:rgba(128,128,128,0.12);font-family:-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;line-height:1.6;';
          var title = document.createElement('h3');
          title.style.margin = '0 0 10px 0';
          title.textContent = 'Clash Verge 前端初始化异常';
          var desc = document.createElement('div');
          desc.style.fontSize = '13px';
          desc.textContent = '后端健康检查状态: HTTP ' + probe.status + ' — ' + String(probe.body || '').slice(0, 240);
          panel.appendChild(title);
          panel.appendChild(desc);
          if (bootErrors.length > 0) {
            var pre = document.createElement('pre');
            pre.style.cssText = 'margin-top:12px;padding:10px;border-radius:6px;background:rgba(0,0,0,0.25);font-size:12px;white-space:pre-wrap;word-break:break-all;';
            pre.textContent = bootErrors.slice(0, 5).join('\n');
            panel.appendChild(pre);
          }
          var btn = document.createElement('button');
          btn.textContent = '重新加载窗口';
          btn.style.cssText = 'margin-top:14px;padding:7px 16px;border-radius:6px;border:none;background:#4b8ef7;color:#fff;cursor:pointer;font-size:13px;';
          btn.onclick = function () { window.location.reload(); };
          panel.appendChild(btn);
          root.appendChild(panel);
        });
    }
  }, 4500);
})();
