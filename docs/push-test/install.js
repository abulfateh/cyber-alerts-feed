'use strict';
(() => {
  const button=document.getElementById('installApp'), status=document.getElementById('installStatus');
  if(!button||!status)return;
  let offer;
  const installed=()=>matchMedia('(display-mode: standalone)').matches||navigator.standalone===true;
  const sync=()=>{button.hidden=installed(); if(installed())status.textContent='App mode';};
  window.addEventListener('beforeinstallprompt', e=>{e.preventDefault();offer=e;sync();});
  window.addEventListener('appinstalled',()=>{offer=null;button.hidden=true;status.textContent='Installed';});
  button.addEventListener('click',async()=>{
    if(!offer){status.textContent='In Chrome, open ⋮ → Add to home screen → Install.';return;}
    try {const prompt=offer;offer=null;await prompt.prompt();const r=await prompt.userChoice;if(r.outcome==='accepted'){button.hidden=true;status.textContent='Installing…';}else status.textContent='Installation skipped.';}
    catch{status.textContent='Use the Chrome menu to install.';}
  });
  sync();
  if(isSecureContext&&'serviceWorker' in navigator)navigator.serviceWorker.register('./push-worker.js',{scope:'./'}).catch(()=>{});
})();
