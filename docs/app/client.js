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
  if(isSecureContext&&'serviceWorker' in navigator)navigator.serviceWorker.register('./app-worker.js',{scope:'./'}).catch(()=>{});
})();

'use strict';
(() => {
  const release = document.querySelector('meta[name="cyber-alerts-release"]').content;
  const releaseUrl = new URL('./index.html', location.href);
  const banner = document.getElementById('releaseBanner');
  const button = document.getElementById('applyRelease');
  let offered = '', pending = false;
  async function check() {
    if (pending || document.visibilityState === 'hidden') return;
    pending = true;
    try {
      const url = new URL(releaseUrl);
      url.searchParams.set('check', Date.now());
      const response = await fetch(url, {cache:'no-store',credentials:'omit',signal:AbortSignal.timeout(12000)});
      if (!response.ok) return;
      const latest = new DOMParser().parseFromString(await response.text(),'text/html')
        .querySelector('meta[name="cyber-alerts-release"]')?.content;
      if (!/^\d{4}\.\d{2}\.\d{2}\.\d{3}$/.test(latest || '') || latest <= release) return;
      offered = latest;
      banner.hidden = false;
    } catch {} finally {pending = false;}
  }
  button.addEventListener('click', () => {
    if (!offered) return;
    const url = new URL(releaseUrl);
    url.searchParams.set('release', offered);
    location.replace(url);
  });
  document.addEventListener('visibilitychange', check);
  window.addEventListener('online', check);
  window.addEventListener('pageshow', check);
  setInterval(check, 60000);
  check();
})();
