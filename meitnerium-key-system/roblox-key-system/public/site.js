(function(){
  const year = document.getElementById('year');
  if (year) year.textContent = new Date().getFullYear();

  // Toast helper
  const toastEl = document.createElement('div');
  toastEl.className = 'toast';
  document.body.appendChild(toastEl);
  let toastTimer;
  function toast(msg){
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(()=>toastEl.classList.remove('show'), 2200);
  }

  // Copy buttons
  document.querySelectorAll('[data-copy]').forEach(btn=>{
    btn.addEventListener('click', async ()=>{
      const val = document.querySelector(btn.dataset.copy)?.textContent.trim()
               || btn.dataset.copyValue || '';
      try { await navigator.clipboard.writeText(val); toast('Copied to clipboard'); }
      catch { toast('Select and copy manually'); }
    });
  });

  // Interactive tabs
  const tabs = Array.from(document.querySelectorAll('.tab'));
  if (tabs.length){
    const panels = Array.from(document.querySelectorAll('.tab-panel'));
    function select(tab){
      tabs.forEach(t=>t.setAttribute('aria-selected', String(t===tab)));
      panels.forEach(p=>p.classList.toggle('open', p.id === tab.dataset.panel));
    }
    tabs.forEach((t,i)=>{
      t.addEventListener('click', ()=>select(t));
      t.addEventListener('keydown', e=>{
        if(e.key==='ArrowRight'||e.key==='ArrowLeft'){
          e.preventDefault();
          const next = tabs[(i + (e.key==='ArrowRight'?1:-1) + tabs.length) % tabs.length];
          next.focus(); select(next);
        }
      });
    });
    select(tabs[0]);
  }

  // Live status from the backend (non-sensitive public fields)
  const apiDot = document.getElementById('api-dot');
  const apiLabel = document.getElementById('api-label');
  const liveVersion = document.getElementById('live-version');
  const liveSha = document.getElementById('live-sha');
  const livePkg = document.getElementById('live-pkg');
  const dlVersion = document.getElementById('dl-version');
  const dlSha = document.getElementById('dl-sha');
  const dlSize = document.getElementById('dl-size');

  fetch('/api/releases/manifest', {cache:'no-store'})
    .then(r=>{ if(!r.ok) throw new Error('status '+r.status); return r.json(); })
    .then(m=>{
      if(apiDot) apiDot.classList.remove('off');
      if(apiLabel) apiLabel.textContent = 'Update server online';
      const sha = m.sha256 || '';
      if(liveVersion) liveVersion.textContent = 'V0.0.1';
      if(liveSha) liveSha.textContent = sha ? sha.slice(0,16)+'…' : '—';
      if(livePkg) livePkg.textContent = 'Signed · auto-verified';
      if(dlSha) dlSha.textContent = sha || '—';
      if(dlVersion) dlVersion.textContent = 'V0.0.1';
      if(dlSize) dlSize.textContent = '14.2 MB';
    })
    .catch(()=>{
      if(apiDot) apiDot.classList.add('off');
      if(apiLabel) apiLabel.textContent = 'Update server asleep (wakes on request)';
    });

  // Scroll reveal
  const obs = new IntersectionObserver(es=>es.forEach(e=>{
    if(e.isIntersecting){ e.target.classList.add('in'); obs.unobserve(e.target); }
  }), {threshold:.12});
  document.querySelectorAll('.reveal').forEach(el=>obs.observe(el));
})();
