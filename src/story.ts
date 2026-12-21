// Scroll story on the landing page: colour states, two hands meeting, a spark
// passing between them and embers rising. Decorative only; the upload tool
// itself never animates. Reduced motion gets colour changes and a still image.

export function startStory(): void {
  const story = document.getElementById('story');
  if (!story) return;
  const root = document.documentElement;
  const steps = story.querySelectorAll<HTMLElement>('.step');

  const io = new IntersectionObserver(
    (entries) => {
      for (const e of entries) if (e.isIntersecting) root.dataset.state = e.target.getAttribute('data-step') ?? '';
    },
    { rootMargin: '-50% 0px -50% 0px' },
  );
  steps.forEach((s) => io.observe(s));
  // Above the story, go back to the default palette.
  new IntersectionObserver(([e]) => {
    if (e && !e.isIntersecting && e.boundingClientRect.top > 0) delete root.dataset.state;
  }).observe(story);

  if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;

  const mobile = matchMedia('(max-width: 640px)').matches;
  const stage = story.querySelector<HTMLElement>('.stage')!;
  const embersBox = story.querySelector<HTMLElement>('.embers')!;
  const count = mobile ? 10 : 24;
  const embers = Array.from({ length: count }, () => {
    const el = document.createElement('span');
    el.className = 'ember';
    el.style.left = `${Math.random() * 100}%`;
    embersBox.append(el);
    return { el, y: Math.random(), speed: 0.4 + Math.random() * 0.8, drift: (Math.random() - 0.5) * 40 };
  });

  let visible = false;
  new IntersectionObserver(([e]) => (visible = !!e?.isIntersecting)).observe(story);

  const maxTravel = mobile ? 18 : 34; // vw each hand starts away from the centre
  let last = performance.now();
  const frame = (t: number) => {
    const dt = Math.min(0.05, (t - last) / 1000);
    last = t;
    if (visible) {
      const r = story.getBoundingClientRect();
      const p = Math.min(1, Math.max(0, -r.top / Math.max(1, r.height - innerHeight)));
      // 0–0.45 hands approach, 0.45–0.7 spark crosses, 0.7–1 burn to ash.
      const meet = Math.min(1, p / 0.45);
      stage.style.setProperty('--travel', `${(maxTravel * (1 - easeOut(meet))).toFixed(2)}vw`);
      const cross = clamp01((p - 0.42) / 0.28);
      stage.style.setProperty('--spark', cross > 0 && p < 0.85 ? '1' : '0');
      stage.style.setProperty('--spark-x', `${((cross - 0.5) * (mobile ? 30 : 60)).toFixed(1)}px`);
      stage.style.setProperty('--spark-s', (1 + clamp01((p - 0.7) / 0.15) * 2).toFixed(2));
      stage.style.setProperty('--hands', (1 - clamp01((p - 0.78) / 0.2) * 0.85).toFixed(2));
      const speed = 0.08 + p * 0.5; // embers rise faster as the story burns
      const h = stage.clientHeight + 24;
      for (const e of embers) {
        e.y += dt * speed * e.speed;
        if (e.y > 1) e.y -= 1;
        e.el.style.transform = `translate3d(${(Math.sin(e.y * 6) * e.drift).toFixed(1)}px, ${(-e.y * h).toFixed(1)}px, 0)`;
        e.el.style.opacity = String((1 - e.y) * (0.3 + p * 0.7));
      }
    }
    requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}

const clamp01 = (x: number) => Math.min(1, Math.max(0, x));
const easeOut = (x: number) => 1 - (1 - x) ** 3;
