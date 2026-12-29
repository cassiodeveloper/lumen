// LUMEN docs. Works for the site (one folder per page) and for the one-file preview.
{
const body=document.body,root=document.documentElement,spa=!!body.dataset.spa;
const mem={get:k=>{try{return localStorage.getItem(k)}catch(e){return null}},set:(k,v)=>{try{localStorage.setItem(k,v)}catch(e){}}};
const T={pt:{copy:'Copiar',copied:'Copiado',none:'Nada encontrado. Tente outra palavra.'},en:{copy:'Copy',copied:'Copied',none:'Nothing found. Try another word.'}};
let lang=body.dataset.lang||mem.get('lumen.lang')||(/^pt/i.test(navigator.language||'')?'pt':'en');
if(!T[lang])lang='en';
const get=(box,id)=>box.querySelector('#'+id+',[data-id='+id+']');
const esc=s=>s.replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
if(spa&&!root.dataset.theme&&mem.get('lumen.theme'))root.dataset.theme=mem.get('lumen.theme');

// opened from disk, without a server: a folder does not open its index.html by itself
if(!spa&&location.protocol==='file:')document.querySelectorAll('a[href]').forEach(x=>{const h=x.getAttribute('href');if(/^[^#:]*\/(#|$)/.test(h))x.setAttribute('href',h.replace(/\/(#|$)/,'/index.html$1'))});

// ---- search
const fold=s=>s.normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase();
const cache={};
async function index(l){
 if(!cache[l]){
  const raw=spa?JSON.parse(document.getElementById('idx').textContent)[l]:await (await fetch(body.dataset.index)).json();
  cache[l]=raw.map(r=>({t:r[0],h:r[1],u:spa?r[2]:body.dataset.home+r[2],x:r[3],ft:fold(r[0]),fh:fold(r[1]),fx:fold(r[3])}))}
 return cache[l]}
function find(ix,q){
 // crude stem, so that "travado" finds "travou"
 const w=fold(q).split(/\s+/).filter(Boolean).map(x=>x.length>6?x.slice(0,-3):x.length>4?x.slice(0,-1):x);
 return ix.map(r=>{let n=0;for(const x of w){const a=(r.ft.includes(x)?(r.h?4:9):0)+(r.fh.includes(x)?8:0)+(r.fx.includes(x)?2:0);if(!a)return null;n+=a}return{r,n}}).filter(Boolean).sort((a,b)=>b.n-a.n).slice(0,8).map(o=>{
  const at=o.r.x.length===o.r.fx.length?o.r.fx.indexOf(w[0]):-1,from=Math.max(0,at-40);let s=(from?'…':'')+o.r.x.slice(from,from+130)+'…';
  return `<a href="${esc(o.r.u)}"><b>${esc(o.r.h||o.r.t)}</b>${o.r.h?esc(o.r.t)+'. ':''}${esc(s)}</a>`}).join('')}

function wire(box){
 const l=box.dataset.book||lang,q=get(box,'q'),hits=get(box,'hits'),wrap=q.closest('.find'),side=get(box,'side'),menu=get(box,'menu');
 let sel=-1;
 const close=()=>{hits.hidden=true;sel=-1;wrap.classList.remove('open')};
 const nav=o=>{side.classList.toggle('open',o);menu.setAttribute('aria-expanded',o)};
 const run=async()=>{const v=q.value.trim();sel=-1;if(!v){hits.hidden=true;return}
  try{const ix=await index(l);if(v!==q.value.trim())return;hits.innerHTML=find(ix,v)||`<p>${T[l].none}</p>`}catch(e){hits.innerHTML=`<p>${T[l].none}</p>`}
  hits.hidden=false};
 q.addEventListener('input',run);
 q.addEventListener('focus',()=>{wrap.classList.add('open');run()});
 q.addEventListener('keydown',e=>{const a=[...hits.querySelectorAll('a')];
  if(e.key==='Escape'){q.value='';q.blur();close()}
  if(!a.length||hits.hidden)return;
  if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();sel=(sel+(e.key==='ArrowDown'?1:-1)+a.length)%a.length;a.forEach((x,i)=>x.classList.toggle('on',i===sel));a[sel].scrollIntoView({block:'nearest'})}
  if(e.key==='Enter'){e.preventDefault();a[Math.max(sel,0)].click()}});
 hits.addEventListener('click',e=>{if(e.target.closest('a')){q.value='';close()}});
 document.addEventListener('pointerdown',e=>{if(!wrap.contains(e.target))close()});
 menu.onclick=()=>nav(!side.classList.contains('open'));
 side.addEventListener('click',e=>{if(e.target.closest('a'))nav(false)});
 document.addEventListener('keydown',e=>{if(e.key==='Escape')nav(false);
  if(e.key==='/'&&!box.hidden&&!/INPUT|TEXTAREA/.test(document.activeElement.tagName)){e.preventDefault();q.focus()}});
 get(box,'theme').onclick=()=>{const dark=root.dataset.theme?root.dataset.theme==='dark':matchMedia('(prefers-color-scheme: dark)').matches;
  root.dataset.theme=dark?'light':'dark';mem.set('lumen.theme',root.dataset.theme)};
 box.querySelector('[data-set-lang]').addEventListener('click',e=>{const to=e.currentTarget.dataset.setLang;mem.set('lumen.lang',to);
  if(spa){e.preventDefault();location.hash='#'+to+location.hash.slice(3)}
  else if(location.hash)e.currentTarget.href+=location.hash});
 const cur=side.querySelector('[aria-current]');if(cur&&!spa)side.scrollTop=cur.offsetTop-side.clientHeight/2;
}

// ---- code blocks
document.querySelectorAll('pre').forEach(p=>{const l=(p.closest('[data-book]')||{dataset:{}}).dataset.book||lang,b=document.createElement('button'),d=document.createElement('div');
 b.className='cp';b.type='button';b.textContent=T[l].copy;d.className='pre';p.replaceWith(d);d.append(p,b);p.tabIndex=0;
 if(p.querySelector('.language-prompt'))p.classList.add('wraps');
 b.onclick=async()=>{const t=p.textContent.trimEnd();let ok=true;
  try{await navigator.clipboard.writeText(t)}catch(e){const a=document.createElement('textarea');a.value=t;a.style.cssText='position:fixed;opacity:0';body.append(a);a.select();try{ok=document.execCommand('copy')}catch(x){ok=false}a.remove()}
  if(ok){b.textContent=T[l].copied;setTimeout(()=>b.textContent=T[l].copy,1600)}}});

// ---- on this page
function spy(){const tocs=[...document.querySelectorAll('[data-id=toc],#toc')].find(t=>t.offsetParent);if(!tocs)return;
 const as=[...tocs.querySelectorAll('a')];let on=as[0];
 for(const a of as){const h=document.getElementById(a.getAttribute('href').split('#')[1]);if(h&&h.getBoundingClientRect().top<140)on=a}
 as.forEach(a=>a.classList.toggle('on',a===on))}
addEventListener('scroll',spy,{passive:true});

if(!spa){wire(body);spy()}
else{
 const books=[...document.querySelectorAll('[data-book]')];books.forEach(wire);
 const show=()=>{const h=decodeURIComponent(location.hash.slice(1)),[page,anchor]=h.split('--');
  const p=document.querySelector(`[data-p="${CSS.escape(page)}"]`)||document.querySelector(`[data-p="${lang}-index"]`),id=p.dataset.p;
  lang=id.slice(0,2);root.lang=lang==='pt'?'pt-BR':'en';
  books.forEach(b=>b.hidden=b.dataset.book!==lang);
  document.querySelectorAll('.page').forEach(x=>x.hidden=x!==p);
  const book=p.closest('.book');
  book.querySelectorAll('[data-id=side] a').forEach(a=>{if(a.dataset.s===id.slice(3)){a.setAttribute('aria-current','page')}else a.removeAttribute('aria-current')});
  const t=anchor&&document.getElementById(h);t?t.scrollIntoView():scrollTo(0,0);spy()};
 addEventListener('hashchange',show);show();
}
}
