/* Language for every page. The choice is kept in localStorage "lumen.lang" and applies to the site, the campaign, /extra and the docs.
   A Portuguese browser landing on an English page goes to the Portuguese version. The opposite does not happen,
   so that search engines can read the Portuguese pages. */
(function () {
  var K = 'lumen.lang', d = document, me = d.currentScript, cur = d.documentElement.lang.slice(0, 2), saved = null;
  var q = (/[?&]lang=(pt|en)/.exec(location.search) || [])[1];
  try { if (q) localStorage.setItem(K, q); saved = localStorage.getItem(K) || localStorage.getItem('lumen-lang'); } catch (e) {}
  var want = q || saved || (cur === 'en' && /^pt\b/i.test(navigator.language || '') ? 'pt' : cur);
  var file = location.protocol === 'file:', fix = function (h) { return file && /(^|\/)$/.test(h.split('#')[0]) ? h.replace(/(#.*)?$/, 'index.html$1') : h; };
  if (want !== cur && me.dataset[want]) location.replace(fix(me.dataset[want]) + location.hash);
  // opened from disk, without a server: a folder does not open its index.html by itself
  if (file) d.addEventListener('DOMContentLoaded', function () {
    d.querySelectorAll('a[href]').forEach(function (a) { var h = a.getAttribute('href'); if (!/^([a-z]+:|#)/i.test(h)) a.setAttribute('href', fix(h)); });
  });
  d.addEventListener('click', function (e) { var a = e.target.closest && e.target.closest('[data-set-lang]'); if (a) try { localStorage.setItem(K, a.dataset.setLang); } catch (_) {} });
})();
