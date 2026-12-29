// Each guide shares one step across its responsive drawings, caption and controls.
const siteMenu = document.querySelector<HTMLDialogElement>('#site-menu');
const preference = window.matchMedia('(prefers-reduced-motion: reduce)');

for (const guide of document.querySelectorAll<HTMLElement>('[data-guide]')) {
  const steps = [...guide.querySelectorAll<HTMLButtonElement>('[data-select]')];
  const playback = guide.querySelector<HTMLButtonElement>('[data-playback]');
  if (!playback || !steps.length) continue;

  const nodes = guide.querySelectorAll('[data-node]');
  const captions = guide.querySelectorAll('[data-caption]');
  let current = 0;
  let visible = false;
  let paused = false;
  let timer: number | undefined;

  function show(index: number) {
    current = index;
    const step = String(index + 1);
    steps.forEach((button, i) => button.setAttribute('aria-pressed', String(i === index)));
    nodes.forEach((node) => node.toggleAttribute('data-active', node.getAttribute('data-node') === step));
    captions.forEach((caption) => caption.toggleAttribute('data-active', caption.getAttribute('data-caption') === step));
  }

  const sync = () => {
    window.clearInterval(timer);
    const running = visible && !siteMenu?.open && !document.hidden && !paused && !preference.matches;
    guide.toggleAttribute('data-running', running);
    playback.textContent = paused ? 'Play' : 'Pause';
    if (running) {
      timer = window.setInterval(() => show((current + 1) % steps.length), 6000);
    }
  };

  const select = (index: number) => {
    paused = true;
    show(index);
    sync();
  };
  steps.forEach((button, i) => button.addEventListener('click', () => select(i)));
  guide.addEventListener('click', (event) => {
    if (!(event.target instanceof Element)) return;
    const node = event.target.closest('[data-node]');
    if (node) select(Number(node.getAttribute('data-node')) - 1);
  });
  playback.addEventListener('click', () => {
    paused = !paused;
    sync();
  });

  show(0);
  guide.setAttribute('data-ready', '');
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) visible = entry.intersectionRatio >= 0.25;
    sync();
  }, { threshold: 0.25 });
  observer.observe(guide);
  siteMenu?.addEventListener('toggle', sync);
  preference.addEventListener('change', sync);
  document.addEventListener('visibilitychange', sync);
  window.addEventListener('pagehide', () => {
    visible = false;
    observer.disconnect();
    sync();
  });
  window.addEventListener('pageshow', () => {
    observer.observe(guide);
    sync();
  });
}

// Scroll-driven scenes
// 1. Runs the diagram's packets only while the diagram is on screen.
// 2. Where CSS scroll-driven animations are missing, marks <html data-motion="io"> and sets data-in on what has
//    scrolled into view, so the CSS can transition instead.

const reduced = preference.matches;

if (!reduced) {
  for (const root of document.querySelectorAll<HTMLElement>('[data-draw-root]')) {
    new IntersectionObserver(([e]) => root.toggleAttribute('data-live', !!e?.isIntersecting), { threshold: 0.35 }).observe(
      root,
    );
  }
}

if (!reduced && !CSS.supports('animation-timeline: view()')) {
  document.documentElement.dataset['motion'] = 'io';
  const mark = (el: Element) => el.setAttribute('data-in', '');

  const once = new IntersectionObserver(
    (entries) => {
      for (const e of entries) {
        if (!e.isIntersecting) continue;
        mark(e.target);
        once.unobserve(e.target);
      }
    },
    { rootMargin: '0px 0px -12% 0px', threshold: 0.15 },
  );
  for (const el of document.querySelectorAll('[data-reveal], [data-dim], [data-draw-root]')) once.observe(el);

  const middle = { rootMargin: '-45% 0px -45% 0px' };
  for (const stage of document.querySelectorAll('[data-stage]')) {
    new IntersectionObserver(([e]) => e?.isIntersecting && mark(stage), middle).observe(stage);
  }

  // Terminal lines appear up to the caption in the middle of the screen, one after another.
  for (const scene of document.querySelectorAll('[data-steps]')) {
    const lines = [...scene.querySelectorAll<HTMLElement>('[data-line]')];
    let shown = 0;
    const show = (step: number) => {
      if (step <= shown) return;
      let delay = 0;
      for (const ln of lines) {
        const s = Number(ln.dataset['step']);
        if (s <= shown || s > step) continue;
        ln.style.setProperty('--d', `${delay}ms`);
        delay += ln.hasAttribute('data-command') ? 260 : 120;
        mark(ln);
      }
      shown = step;
    };
    const captions = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (!e.isIntersecting) continue;
          mark(e.target); // a step that has been reached stays bright
          show(Number((e.target as HTMLElement).dataset['stepCaption']));
        }
      },
      { rootMargin: '-40% 0px -40% 0px' },
    );
    for (const c of scene.querySelectorAll('[data-step-caption]')) captions.observe(c);
  }
}
