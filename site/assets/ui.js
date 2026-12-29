/* Compra, demonstração de DNS e cor do menu. */
(() => {
  // Case à venda? false = os botões do case mostram "Em breve" e abrem a fila de espera, nunca o Stripe.
  const CASE_ON_SALE = false;
  // Links do Stripe (Payment Links). Vazio = o botão abre um aviso de que o pagamento não está conectado, sem fingir venda.
  const STRIPE_CASE_URL = '';
  // Fila do case e do kit: endereço do Google Apps Script que grava na planilha. Vazio = os botões da fila ficam apagados, com "Em breve".
  const LUMEN_WAITLIST_URL = '';
  const BUG_REPORT_URL = { pt: 'https://github.com/cassiodeveloper/lumen#readme', en: 'https://github.com/cassiodeveloper/lumen/blob/main/README.en.md' };
  // Preços por idioma: página em PT mostra reais, página em EN mostra dólares. Mude só aqui e rode o gerador (ele copia os do EN).
  const PRICES = { pt: { case: 89 }, en: { case: 49 } };
  // Link do repositório. Vazio = o botão mostra "GitHub em breve".
  const GITHUB = '';
  const L = window.LUMEN, t = L.t;
  const money = p => { const en = L.lang === 'en', v = PRICES[en ? 'en' : 'pt'][p]; return (en ? 'US$ ' : 'R$ ') + v.toLocaleString(en ? 'en-US' : 'pt-BR', { minimumFractionDigits: v % 1 ? 2 : 0 }); };

  const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];

  // Comprar: com link, vai direto para o Stripe, na mesma aba
  const PAY = { case: STRIPE_CASE_URL }, cart = $('#cart');
  $$('[data-buy]').forEach(b => b.addEventListener('click', () => {
    const p = b.dataset.buy; if (p === 'case' && !CASE_ON_SALE) { if (LUMEN_WAITLIST_URL) join('case'); else $('#comprar').scrollIntoView(); return; }
    if (PAY[p]) { location.href = PAY[p]; return; }
    $$('[data-item]').forEach(e => { e.hidden = e.dataset.item !== p; }); cart.showModal();
  }));

  // Case e kit: fila de espera por email. O campo "produto" (case ou kit) diz na planilha qual dos dois.
  const fila = $('#fila'), ff = $('#filaf'), fn = $('#filan');
  function join(p) {
    if (ff.elements.produto.value !== p) ff.elements.consent.checked = false; // o aceite vale só para o produto mostrado
    ff.elements.produto.value = p; $$('[data-fila]').forEach(e => { e.hidden = e.dataset.fila !== p; });
    ff.hidden = false; fn.textContent = ''; fila.showModal();
  }
  $$('[data-notify]').forEach(b => b.addEventListener('click', () => join('kit')));
  ff.addEventListener('submit', async e => {
    e.preventDefault(); const go = ff.querySelector('[type=submit]'); if (go.disabled) return;
    if (!LUMEN_WAITLIST_URL) { fn.textContent = t('A fila ainda não está conectada. Seu email não foi enviado.'); return; }
    go.disabled = true; fn.textContent = '';
    try {
      const v = ff.elements;
      // no-cors: o Apps Script não deixa ler a resposta. Só uma falha de rede aparece aqui.
      await fetch(LUMEN_WAITLIST_URL, { method: 'POST', mode: 'no-cors', body: new URLSearchParams({ email: v.email.value.trim(), lang: L.lang, produto: v.produto.value, consent: 'sim', website: v.website.value }) });
      ff.reset(); ff.hidden = true; fn.textContent = t('Pronto! Você está na fila.');
    } catch (err) { fn.textContent = t('Não deu para enviar. Confira a internet e tente de novo.'); }
    go.disabled = false;
  });

  $$('dialog').forEach(d => d.addEventListener('click', e => { if (e.target === d || e.target.closest('[data-close]')) d.close(); }));
  $$('[data-bug]').forEach(a => { a.href = BUG_REPORT_URL[L.lang]; });

  const path = $('#path'), opts = $$('.opts button');
  function ask(b) {
    opts.forEach(o => o.setAttribute('aria-pressed', o === b));
    $('#dq').textContent = t(b.dataset.q); $('#da').textContent = t(b.dataset.a);
    path.className = 'path'; void path.offsetWidth;
    path.className = 'path go' + (b.dataset.ok === '1' ? '' : ' no');
  }
  opts.forEach(b => b.addEventListener('click', () => ask(b)));
  ask(opts[0]);

  // textos que mudam com o idioma
  function lang() {
    $$('[data-price]').forEach(e => { e.textContent = money(e.dataset.price); });
    $$('[data-on]').forEach(b => { b.textContent = t(CASE_ON_SALE ? b.dataset.on : 'Em breve'); b.disabled = !CASE_ON_SALE && !LUMEN_WAITLIST_URL && !b.classList.contains('buy'); });
    $$('[data-notify]').forEach(b => { b.textContent = t(LUMEN_WAITLIST_URL ? 'Avise-me' : 'Em breve'); b.disabled = !LUMEN_WAITLIST_URL; });
    $$('[data-gh]').forEach(a => { a.textContent = t(GITHUB ? 'Baixar no GitHub' : 'GitHub em breve'); if (GITHUB) a.href = GITHUB; else { a.setAttribute('role', 'link'); a.setAttribute('aria-disabled', 'true'); } });
    const b = opts.find(o => o.getAttribute('aria-pressed') === 'true'); $('#dq').textContent = t(b.dataset.q); $('#da').textContent = t(b.dataset.a);
  }
  L.on.push(lang); lang();

  // QR ilustrativo: tem a cara de um QR, mas não leva a lugar nenhum
  L.qr = (g, x, y, w) => {
    const n = 25, c = w / n; let r = 7; g.fillStyle = '#141414';
    for (let i = 0; i < n * n; i++) { r = (r * 16807) % 2147483647; const a = i % n, b = i / n | 0; if (!((a < 8 && b < 8) || (a > 16 && b < 8) || (a < 8 && b > 16)) && r % 100 < 48) g.fillRect(x + a * c, y + b * c, c + .4, c + .4); }
    for (const [a, b] of [[0, 0], [18, 0], [0, 18]]) { g.fillStyle = '#141414'; g.fillRect(x + a * c, y + b * c, 7 * c, 7 * c); g.fillStyle = '#fff'; g.fillRect(x + (a + 1) * c, y + (b + 1) * c, 5 * c, 5 * c); g.fillStyle = '#141414'; g.fillRect(x + (a + 2) * c, y + (b + 2) * c, 3 * c, 3 * c); }
  };
  { const g = $('#qr').getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, 232, 232); L.qr(g, 16, 16, 200); }

  const film = $('#topo'), dark = $('#recursos');
  function nav() {
    const past = film.getBoundingClientRect().bottom < 72, r = dark.getBoundingClientRect();
    document.body.classList.toggle('past', past);
    if (past) document.body.classList.remove('night'); // salto pelo menu ainda na cena escura
    document.body.classList.toggle('overdark', past && r.top < 36 && r.bottom > 36);
  }
  addEventListener('scroll', nav, { passive: true }); nav();
})();
