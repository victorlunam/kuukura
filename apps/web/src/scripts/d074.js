/* kuukura D-074/D-075: anchor framing, active nav state.
   External file so the production CSP (script-src 'self') accepts it. */
(function () {
  'use strict';
  var header = document.querySelector('header.nav');
  var reduce = window.matchMedia('(prefers-reduced-motion: reduce)');
  var links = Array.from(document.querySelectorAll('.nav-links a[href^="#"], #site-menu a[href^="#"]'));
  var sections = Array.from(document.querySelectorAll('.nav-links a'), function (link) {
    return document.getElementById(link.hash.slice(1));
  });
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

  /* Key visual = the section's protagonist graphic or table, including the guide. */
  function keyVisualBottom(sec) {
    var end = null;
    var pick = [];
    if (sec.id === 'grants') {
      pick = [sec.querySelector('.m2-table')];
    } else if (sec.id === 'audit') {
      var cards = sec.querySelector('.audit-cards-wrap');
      pick = [visible(cards) ? cards : sec.querySelector('.m2-audit-grid')];
    } else {
      pick = [sec.querySelector('[data-guide]')];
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
    setActive(id);
  }

  document.addEventListener('click', function (e) {
    var a = e.target.closest && e.target.closest('a[href^="#"]');
    if (!a || e.defaultPrevented || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    var id = a.getAttribute('href').slice(1);
    if (!sections.includes(document.getElementById(id))) return;
    e.preventDefault();
    goTo(id, true);
  });

  window.addEventListener('hashchange', function () {
    var id = location.hash.slice(1);
    if (sections.includes(document.getElementById(id))) goTo(id, false);
  });

  window.addEventListener('load', function () {
    var id = location.hash.slice(1);
    if (sections.includes(document.getElementById(id))) setTimeout(function () { goTo(id, false); }, 0);
  });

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
    var active = sections[0];
    sections.forEach(function (section) {
      if (section.getBoundingClientRect().top <= line) active = section;
    });
    if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2) {
      active = sections[sections.length - 1];
    }
    setActive(active.id);
  }
  window.addEventListener('scroll', spy, { passive: true });
  window.addEventListener('resize', spy);
  window.addEventListener('pageshow', spy);
  spy();
})();
