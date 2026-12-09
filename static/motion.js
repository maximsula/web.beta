const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
const canvas = document.querySelector("#hero-canvas");
const video = document.querySelector(".escalator");

if (canvas) {
  const ctx = canvas.getContext("2d");
  const circles = [
    { x: 1101.5, y: 348.5, radius: 173.5, dx: 12, dy: 14, phase: 0.1, blur: 0.15 },
    { x: 1412.5, y: 718.5, radius: 173.5, dx: 10, dy: 12, phase: 2.2, blur: 0.49 },
    { x: 948, y: 982, radius: 218, dx: 15, dy: 11, phase: 4.3, blur: 0.82 },
  ];
  const cycle = 2 * Math.PI;
  const start = performance.now();
  let visible = false;
  let frame = null;

  function disk(x, y, radius, color, blur) {
    ctx.filter = blur > 0 ? "blur(" + blur + "px)" : "none";
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(x, y, radius, 0, cycle);
    ctx.fill();
  }

  function draw(now) {
    const progress = ((now - start) % 8000) / 8000;
    const angle = cycle * progress;
    ctx.filter = "none";
    ctx.fillStyle = "#d7d7d7";
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    for (const { x, y, radius, dx, dy, phase, blur } of circles) {
      const cx = x + dx * (Math.sin(angle + phase) - Math.sin(phase));
      const cy = y + dy * (Math.cos(angle + phase) - Math.cos(phase));
      const pulse = Math.max(0, Math.cos(cycle * (progress - blur)));
      disk(cx + 7, cy + 15, radius + 1, "rgba(35,35,35,.23)", 13);
      disk(cx, cy, radius, "#4e4e4e", 4 * pulse ** 5);
    }
  }

  function tick(now) {
    draw(now);
    frame = requestAnimationFrame(tick);
  }

  function sync() {
    const animate = visible && !document.hidden && !reducedMotion.matches;
    if (animate && frame === null) frame = requestAnimationFrame(tick);
    if (!animate && frame !== null) {
      cancelAnimationFrame(frame);
      frame = null;
    }
  }

  if (ctx) {
    draw(start);
    new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      sync();
    }).observe(canvas);
    reducedMotion.addEventListener("change", sync);
    document.addEventListener("visibilitychange", sync);
  }
}

if (video) {
  let visible = false;
  function syncVideo() {
    if (visible && !document.hidden && !reducedMotion.matches) {
      video.play().catch(() => {});
    } else {
      video.pause();
    }
  }

  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    syncVideo();
  }).observe(video);
  reducedMotion.addEventListener("change", syncVideo);
  document.addEventListener("visibilitychange", syncVideo);
}
