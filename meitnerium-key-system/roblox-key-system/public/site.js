(function(){
  const year=document.getElementById('year');
  if(year) year.textContent=new Date().getFullYear();
  const dot=document.getElementById('api-dot'), label=document.getElementById('api-label');
  fetch('/api/health',{cache:'no-store'})
    .then(r=>{ if(!r.ok) throw 0; if(dot) dot.classList.remove('off'); if(label) label.textContent='Update server online'; })
    .catch(()=>{ if(dot) dot.classList.add('off'); if(label) label.textContent='Update server asleep'; });
})();
