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
  if(isSecureContext&&'serviceWorker' in navigator)navigator.serviceWorker.register('./app-worker.js',{scope:'./',updateViaCache:'none'}).catch(()=>{});
})();

'use strict';
(() => {
  const release = document.querySelector('meta[name="cyber-alerts-release"]').content;
  const releaseUrl = new URL('./index.html', location.href);
  const banner = document.getElementById('releaseBanner');
  const button = document.getElementById('applyRelease');
  const valid = value => /^\d{4}\.\d{2}\.\d{2}\.\d{3}$/.test(value || '');
  const timeout = () => typeof AbortSignal.timeout === 'function' ? AbortSignal.timeout(12000) : undefined;
  const key = 'cyber-alerts:last-loaded-release';
  const lastLoaded = () => {
    try {
      const value = localStorage.getItem(key);
      return valid(value) ? value : '';
    } catch { return ''; }
  };
  // Record what actually loaded, never a click or an advertised version.
  const previous = lastLoaded();
  const requested = new URL(location.href).searchParams.get('release');
  if (release > previous) {
    try { localStorage.setItem(key, release); } catch {}
  }
  if (requested === release && previous !== release) {
    // Old clients open a versioned index. Refresh both unversioned entry points
    // even if the new worker hasn't claimed the installed app yet.
    for (const path of ['./', './index.html']) {
      fetch(new URL(path, location.href), {
        cache:'reload', credentials:'same-origin', signal:timeout()
      }).then(r => r.arrayBuffer()).catch(()=>{});
    }
  }

  let offered = '', pending = false, leaving = false;
  function openRelease(version) {
    if (!valid(version) || version <= release || leaving) return;
    const url = new URL(releaseUrl);
    const current = new URL(location.href);
    const lang = current.searchParams.get('lang');
    if (lang === 'ar' || lang === 'en') url.searchParams.set('lang', lang);
    url.hash = current.hash;
    url.searchParams.set('release', version);
    url.searchParams.set('refresh', Date.now());
    leaving = true;
    location.replace(url.href);
  }
  async function check() {
    if (pending || leaving || document.visibilityState === 'hidden') return;
    pending = true;
    try {
      const url = new URL(releaseUrl);
      url.searchParams.set('check', Date.now());
      const response = await fetch(url, {cache:'no-store', credentials:'omit', signal:timeout()});
      if (!response.ok) return;
      const latest = new DOMParser().parseFromString(await response.text(),'text/html')
        .querySelector('meta[name="cyber-alerts-release"]')?.content;
      if (!valid(latest)) return;
      if (latest <= release) {
        offered = '';
        banner.hidden = true;
        return;
      }
      // An older restored window can catch up to an already loaded release.
      // Never retry a failed navigation automatically or hide a genuine update.
      if (latest === lastLoaded() && requested !== latest) {
        openRelease(latest);
        return;
      }
      offered = latest;
      banner.hidden = false;
    } catch {} finally {pending = false;}
  }
  button.addEventListener('click', () => openRelease(offered));
  document.addEventListener('visibilitychange', check);
  window.addEventListener('online', check);
  window.addEventListener('pageshow', e => {
    if (e.persisted) { leaving = false; pending = false; }
    check();
  });
  setInterval(check, 60000);
  check();
})();
