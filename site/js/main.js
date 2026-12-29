const sections = document.querySelectorAll('main section');
const links = Array.from(document.querySelectorAll('.nav a'));
if ('IntersectionObserver' in window) {
  const observer = new IntersectionObserver(entries => {
    for (const entry of entries) {
      if (entry.isIntersecting) {
        entry.target.classList.add('entered');
        observer.unobserve(entry.target);
      }
    }
  }, { threshold: 0.12 });
  sections.forEach(section => observer.observe(section));
}

function updateNavigation() {
  const distance = document.documentElement.scrollHeight - innerHeight;
  const progress = distance > 0 ? 100 * scrollY / distance : 0;
  document.documentElement.style.setProperty('--read', progress + '%');
  const current = links.filter(link =>
    document.querySelector(link.hash).getBoundingClientRect().top <= innerHeight * 0.45
  ).pop();
  for (const link of links) {
    if (link === current) link.setAttribute('aria-current', 'location');
    else link.removeAttribute('aria-current');
  }
}

addEventListener('scroll', updateNavigation, { passive: true });
addEventListener('resize', updateNavigation);
updateNavigation();

// Color journey: the header changes phase with the section under it
const headerEl = document.querySelector('header');
const themeMeta = document.querySelector('meta[name="theme-color"]');
const themeColors = { dark: '#090909', red: '#7d0f1a', light: '#faf9f5' };
function updatePhase() {
  const probe = headerEl.getBoundingClientRect().bottom + 2;
  let phase = 'dark';
  for (const section of sections) {
    const r = section.getBoundingClientRect();
    if (r.top <= probe && r.bottom > probe) {
      if (section.classList.contains('red')) phase = 'red';
      else if (section.classList.contains('white')) {
        // at dawn, it only turns to "light" after the gradient has brightened
        const dawn = (section.id === 'agir' || section.id === 'act') ? parseFloat(getComputedStyle(section).paddingTop) * 0.6 : 0;
        phase = probe - r.top > dawn ? 'light' : 'red';
      }
      break;
    }
  }
  if (currentPhase !== phase) {
    document.body.dataset.phase = phase;
    if (themeMeta) themeMeta.content = themeColors[phase];
    currentPhase = phase;
  }
}
let currentPhase = null;
addEventListener('scroll', updatePhase, { passive: true });
addEventListener('resize', updatePhase);
updatePhase();
