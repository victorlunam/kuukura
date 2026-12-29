// Hover previews a comparison. A click, tap or keyboard activation keeps the choice.
const inView = new IntersectionObserver((entries) => {
  for (const entry of entries) entry.target.toggleAttribute('data-in-view', entry.isIntersecting);
});
for (const diagram of document.querySelectorAll<HTMLElement>('[data-diagram]')) {
  const controls = diagram.querySelector<HTMLElement>('.switch')!;
  const buttons = Array.from(controls.querySelectorAll('button'));
  let chosen = 0;
  function show(index: number) {
    diagram.dataset.view = String(index);
    buttons.forEach((button, i) => button.setAttribute('aria-pressed', String(index === i)));
  }
  buttons.forEach((button, index) => {
    button.addEventListener('pointerenter', event => {
      if (event.pointerType === 'mouse') show(index);
    });
    button.addEventListener('click', () => {
      chosen = index;
      show(chosen);
    });
    button.addEventListener('keydown', event => {
      if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
      event.preventDefault();
      const next = buttons[1 - index]!;
      next.focus();
      next.click();
    });
  });
  controls.addEventListener('pointerleave', () => show(chosen));
  diagram.toggleAttribute('data-ready', true);
  inView.observe(diagram);
}

// Keep native fragment history, including back and forward. Follow the actual reading position.
const links = [...document.querySelectorAll<HTMLAnchorElement>('.nav-links a, #site-menu a[href^="#"]')];
const chapters = [...document.querySelectorAll<HTMLElement>('.chapter')];
if (chapters.length) {
  let active: HTMLElement | undefined;
  function update() {
    const current = chapters.findLast(section => section.getBoundingClientRect().top <= innerHeight * .4);
    if (current === active) return;
    active = current;
    for (const link of links) {
      if (link.hash === '#' + current?.id) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    }
  }
  update();
  window.addEventListener('scroll', update, { passive: true });
  window.addEventListener('resize', update);
  window.addEventListener('pageshow', update);
}
