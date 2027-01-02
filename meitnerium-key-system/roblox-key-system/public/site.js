(function(){
  const year=document.getElementById('year');
  if(year) year.textContent=new Date().getFullYear();

  const toastEl=document.createElement('div');
  toastEl.className='toast';
  document.body.appendChild(toastEl);
  let t;
  function toast(msg){
    toastEl.textContent=msg; toastEl.classList.add('show');
    clearTimeout(t); t=setTimeout(()=>toastEl.classList.remove('show'),2000);
  }

  document.querySelectorAll('[data-copy]').forEach(btn=>{
    btn.addEventListener('click',async()=>{
      const val=document.querySelector(btn.dataset.copy)?.textContent.trim()||'';
      try{ await navigator.clipboard.writeText(val); toast('Copied'); }
      catch{ toast('Copy manually'); }
    });
  });

  const tabs=Array.from(document.querySelectorAll('.tab'));
  if(tabs.length){
    const panels=Array.from(document.querySelectorAll('.tab-panel'));
    const select=tab=>{
      tabs.forEach(x=>x.setAttribute('aria-selected',String(x===tab)));
      panels.forEach(p=>p.classList.toggle('open',p.id===tab.dataset.panel));
    };
    tabs.forEach((tab,i)=>{
      tab.addEventListener('click',()=>select(tab));
      tab.addEventListener('keydown',e=>{
        if(e.key==='ArrowRight'||e.key==='ArrowLeft'){
          e.preventDefault();
          const next=tabs[(i+(e.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length];
          next.focus(); select(next);
        }
      });
    });
    select(tabs[0]);
  }

  // Lightweight online check (11 bytes) instead of fetching the full manifest.
  const dot=document.getElementById('api-dot'), label=document.getElementById('api-label');
  fetch('/api/health',{cache:'no-store'})
    .then(r=>{ if(!r.ok) throw 0; if(dot) dot.classList.remove('off'); if(label) label.textContent='Update server online'; })
    .catch(()=>{ if(dot) dot.classList.add('off'); if(label) label.textContent='Update server asleep'; });
})();
