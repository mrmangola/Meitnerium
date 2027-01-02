(function(){
  const year=document.getElementById('year');
  if(year) year.textContent=new Date().getFullYear();

  const toastEl=document.createElement('div');
  toastEl.className='toast'; document.body.appendChild(toastEl);
  let t;
  document.querySelectorAll('[data-copy]').forEach(btn=>btn.addEventListener('click',async()=>{
    const val=document.querySelector(btn.dataset.copy)?.textContent.trim()||'';
    try{ await navigator.clipboard.writeText(val); toastEl.textContent='Copied'; }
    catch{ toastEl.textContent='Copy manually'; }
    toastEl.classList.add('show'); clearTimeout(t); t=setTimeout(()=>toastEl.classList.remove('show'),2000);
  }));

  const dot=document.getElementById('api-dot'), label=document.getElementById('api-label');
  fetch('/api/health',{cache:'no-store'})
    .then(r=>{ if(!r.ok) throw 0; if(dot) dot.classList.remove('off'); if(label) label.textContent='Update server online'; })
    .catch(()=>{ if(dot) dot.classList.add('off'); if(label) label.textContent='Update server asleep'; });

  const sha=document.getElementById('dl-sha');
  if(sha) fetch('/api/releases/manifest',{cache:'no-store'})
    .then(r=>r.ok?r.json():Promise.reject()).then(m=>{ sha.textContent=m.sha256||'—'; })
    .catch(()=>{ sha.textContent='—'; });
})();
