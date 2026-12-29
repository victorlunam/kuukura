/* kuukura D-074/D-075: anchor framing, active nav state, motion replay on enter.
   External file so the production CSP (script-src 'self') accepts it. */
(function () {
  'use strict';
  var html = document.documentElement;
  var header = document.querySelector('header.nav');
  var reduce = window.matchMedia('(prefers-reduced-motion: reduce)');
  var NAV_IDS = ['system', 'custody', 'grants', 'audit', 'self-host'];
  var GAP = 16;   // breathing room between sticky header and section label
  var EDGE = 12;  // minimum room kept under the key visual

  function visible(el) {
    if (!el) return false;
    var r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  }
  function docTop(el) { return el.getBoundingClientRect().top + window.scrollY; }
  function docBottom(el) { return el.getBoundingClientRect().bottom + window.scrollY; }
  function headerH() { return header ? header.getBoundingClientRect().height : 69; }

  /* Key visual = the section's protagonist graphic or table, plus its mobile pin legend. */
  function keyVisualBottom(sec) {
    var end = null;
    var pick = [];
    if (sec.id === 'grants') {
      pick = [sec.querySelector('.m2-table')];
    } else if (sec.id === 'audit') {
      var cards = sec.querySelector('.audit-cards-wrap');
      pick = [visible(cards) ? cards : sec.querySelector('.m2-audit-grid')];
    } else {
      var svg = Array.prototype.filter.call(sec.querySelectorAll('svg'), visible)[0];
      pick = [svg];
      var legend = sec.querySelector('.pin-legend');
      if (visible(legend)) pick.push(legend);
    }
    pick.forEach(function (el) { if (el) end = Math.max(end === null ? -Infinity : end, docBottom(el)); });
    return end;
  }

  /* Scroll position that frames label + H2 + key visual below the sticky header. */
  function frameTarget(sec) {
    if (sec.id === 'system') return 0;
    var H = headerH();
    var vh = window.innerHeight;
    var maxY = document.documentElement.scrollHeight - vh;
    var secTop = docTop(sec);
    var secH = docBottom(sec) - secTop;
    var label = sec.querySelector('.sec-index') || sec;
    var padTop = docTop(label) - secTop;
    var y;
    if (secH <= vh - H + 1) {
      /* Whole section fits under the header (short sections are stretched to exactly this
         height on desktop, with their content centred inside): section top flush under the header. */
      y = secTop - H;
    } else if (secH <= vh && vh - secH + padTop >= H + 8) {
      /* Section fits in the full viewport: align its bottom to the viewport bottom,
         letting only empty top padding slide under the header. Label stays visible. */
      y = secTop + secH - vh;
    } else {
      /* Section taller than the viewport: section top flush under the header, label + H2 first,
         unless the key visual (Grants table, first Audit row, diagram) would be cut at the bottom.
         Then slide only empty top padding under the header, keeping the label >= 16px below it,
         and only as far as needed to show the key visual. Never shrink content. */
      y = secTop - H;
      var kv = keyVisualBottom(sec);
      if (sec.id === 'audit') {
        var first = sec.querySelector('.audit-cards li');
        if (visible(first)) kv = docBottom(first);
      }
      if (kv !== null && kv - y > vh - EDGE) {
        var gap = window.innerWidth <= 960 ? GAP + 1 : GAP;
        var maxY2 = docTop(label) - H - gap;
        var need = kv - vh + EDGE;
        y = Math.max(y, Math.min(need, maxY2));
      }
    }
    return Math.max(0, Math.min(maxY, Math.round(y)));
  }

  /* Keyboard/nav activation: move focus into the target section heading without scrolling. */
  function focusTarget(sec) {
    var t = sec.id === 'system' ? (sec.querySelector('h1') || sec) : (sec.querySelector('h2') || sec);
    if (!t.hasAttribute('tabindex')) t.setAttribute('tabindex', '-1');
    try { t.focus({ preventScroll: true }); } catch (e) { t.focus(); }
  }

  function goTo(id, push) {
    var sec = document.getElementById(id);
    if (!sec) return;
    var y = frameTarget(sec);
    window.scrollTo({ top: y, behavior: reduce.matches ? 'auto' : 'smooth' });
    if (push && history.pushState) {
      if (location.hash === '#' + id) history.replaceState(null, '', '#' + id);
      else history.pushState(null, '', '#' + id);
    }
    if (push) focusTarget(sec);
    setActive(id === 'system' ? 'system' : id);
  }

  document.addEventListener('click', function (e) {
    var a = e.target.closest && e.target.closest('a[href^="#"]');
    if (!a) return;
    var id = a.getAttribute('href').slice(1);
    if (NAV_IDS.indexOf(id) === -1 && id !== 'deploy') return;
    e.preventDefault();
    var menu = document.getElementById('mobile-menu');
    if (menu && menu.open) menu.open = false;
    goTo(id, true);
  });

  window.addEventListener('hashchange', function () {
    var id = location.hash.slice(1);
    if (document.getElementById(id) && (NAV_IDS.indexOf(id) !== -1 || id === 'deploy')) goTo(id, false);
  });

  window.addEventListener('load', function () {
    var id = location.hash.slice(1);
    if (id && document.getElementById(id)) setTimeout(function () { goTo(id, false); }, 0);
  });

  /* Active nav state via IntersectionObserver: a 1px band at 40% of the viewport height. */
  var links = Array.prototype.slice.call(document.querySelectorAll('.nav-links a[href^="#"], #mobile-menu nav a[href^="#"]'));
  var current = null;
  function setActive(id) {
    if (id === current) return;
    current = id;
    links.forEach(function (l) {
      if (l.getAttribute('href') === '#' + id) l.setAttribute('aria-current', 'location');
      else l.removeAttribute('aria-current');
    });
  }
  function spy() {
    var line = window.innerHeight * 0.4;
    var active = NAV_IDS[0];
    NAV_IDS.forEach(function (id) {
      var s = document.getElementById(id);
      if (s && s.getBoundingClientRect().top <= line) active = id;
    });
    var dep = document.getElementById('deploy');
    if (dep && dep.getBoundingClientRect().top <= line) active = 'self-host';
    if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2) active = 'self-host';
    setActive(active);
  }
  if ('IntersectionObserver' in window) {
    var spyIo = null;
    var armSpy = function () {
      if (spyIo) spyIo.disconnect();
      var vh = window.innerHeight;
      var top = Math.round(vh * 0.4);
      spyIo = new IntersectionObserver(function () { spy(); }, {
        rootMargin: '-' + top + 'px 0px -' + Math.max(0, vh - top - 1) + 'px 0px',
        threshold: 0
      });
      NAV_IDS.concat(['deploy']).forEach(function (id) {
        var s = document.getElementById(id);
        if (s) spyIo.observe(s);
      });
    };
    armSpy();
    window.addEventListener('resize', armSpy);
  } else {
    window.addEventListener('scroll', function () { spy(); }, { passive: true });
  }
  window.addEventListener('scroll', function () {
    if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2) spy();
  }, { passive: true });
  spy();

  /* Motion replay (D-072 default): each diagram plays its 3 cycles when it enters the viewport,
     and again when it re-enters. prefers-reduced-motion stays static. */
  if (!reduce.matches && 'IntersectionObserver' in window) {
    html.classList.add('motion-replay');
    var groups = [];
    Array.prototype.forEach.call(document.querySelectorAll('[class*="anim-"]'), function (el) {
      var host = el.closest('svg');
      if (host && groups.indexOf(host) === -1) groups.push(host);
    });
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        var svg = en.target;
        if (en.isIntersecting && en.intersectionRatio >= 0.35) {
          if (!svg.classList.contains('motion-play')) {
            svg.classList.remove('motion-done');
            svg.classList.add('motion-play');
          }
        } else if (!en.isIntersecting) {
          svg.classList.remove('motion-play');
        }
      });
    }, { threshold: [0, 0.35] });
    groups.forEach(function (g) { io.observe(g); });
  }
})();
