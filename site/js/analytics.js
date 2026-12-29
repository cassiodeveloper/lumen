// Preencha com o ID do fluxo Web da campanha (G-…).
const measurementId = '';
if (/^G-[A-Z0-9]+$/.test(measurementId) && /^https?:$/.test(location.protocol)) {
  const button = document.getElementById('analytics-choice');
  const preference = 'lumen.analytics.optIn';
  let enabled = false;
  try {
    enabled = localStorage.getItem(preference) === 'yes';
  } catch {
    // Com armazenamento indisponível, a escolha vale para esta página.
  }
  let loaded = false;
  window.dataLayer = window.dataLayer || [];
  function gtag() { window.dataLayer.push(arguments); }
  function applyChoice() {
    window['ga-disable-' + measurementId] = !enabled;
    button.hidden = false;
    button.setAttribute('aria-pressed', String(enabled));
    button.textContent = enabled
      ? (button.dataset.on || 'Desativar estatísticas de visita')
      : (button.dataset.off || 'Permitir estatísticas de visita (Google Analytics)');
    if (!enabled || loaded) return;
    loaded = true;
    gtag('js', new Date());
    gtag('config', measurementId, {
      allow_google_signals: false,
      allow_ad_personalization_signals: false,
      page_location: location.origin + location.pathname
    });
    const tag = document.createElement('script');
    tag.async = true;
    tag.src = 'https://www.googletagmanager.com/gtag/js?id=' + measurementId;
    document.head.append(tag);
  }
  button.addEventListener('click', () => {
    enabled = !enabled;
    try {
      localStorage.setItem(preference, enabled ? 'yes' : 'no');
    } catch { /* A preferência continua válida nesta página. */ }
    applyChoice();
  });
  applyChoice();
}
