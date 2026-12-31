// SiteShield admin (plugin screens only). Delegated listeners, no inline handlers.
(function () {
  'use strict';

  // 0.2.1: WordPress core JS moves admin notices to just after the first
  // h1/h2 in .wrap — with no h1 that was a card heading, squeezing theme/
  // plugin notices (e.g. WoodMart/TGMPA) inside the dashboard cards.
  // Relocate every third-party notice into the full-width notices zone
  // above the shell. Notices are moved, never hidden or suppressed;
  // dismiss buttons keep working (nodes are reparented, not cloned).
  function relocateNotices() {
    var zone = document.getElementById('ss-notices');
    if (!zone) { return; }
    var scope = document.getElementById('wpbody-content') || document.body;
    var nodes = scope.querySelectorAll('.notice, .updated, .error, .update-nag');
    nodes.forEach(function (node) {
      if (zone.contains(node)) { return; }
      if (node.classList.contains('ss-notice')) { return; } // our own messages stay in place
      if (node.closest && node.closest('.ss-main, .ss-sidebar, .ss-topbar')) {
        zone.appendChild(node);
      } else if (!node.closest || !node.closest('.ss-wrap')) {
        zone.appendChild(node);
      } else {
        zone.appendChild(node);
      }
    });
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', relocateNotices);
  } else {
    relocateNotices();
  }
  // Some notices are injected shortly after load (update checks etc.).
  window.setTimeout(relocateNotices, 600);
  window.setTimeout(relocateNotices, 1800);

  document.addEventListener('click', function (e) {
    var themeBtn = e.target.closest('[data-ss-set-theme]');
    if (themeBtn) {
      var wrap = document.querySelector('.ss-wrap');
      if (wrap) { wrap.setAttribute('data-ss-theme', themeBtn.getAttribute('data-ss-set-theme')); }
      // Form still submits to persist the choice in user meta.
    }
    var menuBtn = e.target.closest('[data-ss-menu]');
    if (menuBtn) {
      var sidebar = document.querySelector('.ss-sidebar');
      if (sidebar) {
        var open = sidebar.classList.toggle('open');
        menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      }
    }
    var confirmBtn = e.target.closest('[data-ss-confirm]');
    if (confirmBtn && !window.confirm(confirmBtn.getAttribute('data-ss-confirm'))) {
      e.preventDefault();
    }
  });
})();
// 0.2.2: collapse menu + subtab active state (delegated, persisted locally).
(function () {
  'use strict';
  var shell = document.querySelector('.ss-shell');
  try {
    if (shell && window.localStorage.getItem('ss_sidebar_collapsed') === '1') {
      shell.classList.add('ss-collapsed');
    }
  } catch (e) {}
  document.addEventListener('click', function (e) {
    var collapse = e.target.closest('[data-ss-collapse]');
    if (collapse && shell) {
      var collapsed = shell.classList.toggle('ss-collapsed');
      collapse.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
      try { window.localStorage.setItem('ss_sidebar_collapsed', collapsed ? '1' : '0'); } catch (err) {}
    }
    var sub = e.target.closest('[data-ss-subtab]');
    if (sub) {
      document.querySelectorAll('[data-ss-subtab]').forEach(function (n) { n.classList.remove('active'); });
      sub.classList.add('active');
    }
  });
})();
