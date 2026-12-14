'use strict';
(() => {
 const q=id=>document.getElementById(id), form=q('pushSettings');
 if(!form) return;
 const note=q('pushStatus'), key='cyber-alerts:cloudflare:device:v1';
 const backend=form.dataset.backend;
 const u=new URL(backend);
 if(u.protocol!=='https:'||!u.hostname.endsWith('.workers.dev')||u.pathname!=='/'||u.username||u.password||u.port||u.search||u.hash)return;
 const b64=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
 const decode=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-s.length%4)%4)),x=>x.charCodeAt(0));
 const display=x=>note.textContent=x;
 function token(create){
   let t=localStorage.getItem(key);
   if(!t&&create){t=b64(crypto.getRandomValues(new Uint8Array(32)));localStorage.setItem(key,t);}
   return t;
 }
 async function api(path,method='GET',data,t){
  const res=await fetch(new URL(path,backend),{method,credentials:'omit',cache:'no-store',redirect:'error',
   signal:AbortSignal.timeout(10000),headers:{...(t?{Authorization:'Bearer '+t}:{}),...(data?{'Content-Type':'application/json'}:{})},
   body:data?JSON.stringify(data):undefined});
  const j=await res.json();
  if(!res.ok)throw Error(j.error||'Could not contact push service.');
  return j;
 }
 let reg, services, busy=false, prefs, live=false;
 fetch(new URL('/health',backend),{credentials:'omit',cache:'no-store',signal:AbortSignal.timeout(7000)}).then(r=>r.ok?r.json():null).then(v=>{live=v?.live===true; if(live&&q('notificationMode'))q('notificationMode').textContent='Phone notifications are available for devices that opt in.';}).catch(()=>{});
 const summarize=()=>{const f=window.getCyberAlertFilters?.()??{};
   const chosen=Object.entries(f).filter(([,v])=>Array.isArray(v)&&v.length);
   q('pushFilterSummary').textContent=chosen.length?chosen.map(([k,v])=>k.replaceAll('_',' ')+': '+v.join(', ')).join(' · '):'No vulnerability filter selected. If enabled, all new vulnerability alerts will match.';
   return f;
 };
 const sync=()=>{q('pushEnable').disabled=busy||!reg||!services;q('pushTest').disabled=busy||!prefs||!services;q('pushOff').disabled=busy||!prefs||!services;};
 async function work(fn){
  if(busy)return;busy=true;sync();try{await fn();}catch(e){display(e.message);}finally{busy=false;sync();}
 }
 form.addEventListener('toggle',()=>{
  if(!form.open)return;summarize();
  work(async()=>{
   if(!isSecureContext||!('Notification'in window)||!('serviceWorker'in navigator)||!('PushManager'in window))throw Error('Web Push is not supported here. On iPhone, first install the app to the Home Screen.');
   reg=await navigator.serviceWorker.getRegistration(new URL('./', location.href));
   if(!reg||!reg.active)throw Error('The notification worker is starting. Reopen settings in a moment.');
   services=await api('/api/key');
   if(token(false)){
    try{prefs=(await api('/api/subscription','GET',null,token(false))).prefs;}catch(e){prefs=null;}
   }
   if(prefs){
    q('pushVuln').checked=prefs.vulnerabilities;q('pushNews').checked=prefs.news;
    const parts=Object.entries(prefs.filters).filter(([,v])=>v.length).map(([k,v])=>k.replaceAll('_',' ')+': '+v.join(', '));
    display('Saved on this device: '+(prefs.vulnerabilities?(parts.join(' · ')||'all vulnerability alerts'):'vulnerability alerts off')+(prefs.news?' · news on':' · news off'));
   } else display(services.enrollment?'Choose categories and save the current dashboard filters.':'New enrollment is currently closed.');
  });
 });
 document.addEventListener('change',e=>{if(form.open&&!form.contains(e.target))summarize();});
 q('pushEnable').addEventListener('click',()=>{
  // Request permission before the first await, while gesture activation is still present.
  work(async()=>{
   const filters=summarize();
   if(!q('pushVuln').checked&&!q('pushNews').checked)throw Error('Choose a notification category.');
   if(!prefs&&!services.enrollment)throw Error('New enrollment is currently closed.');
   if(await Notification.requestPermission()!=='granted')throw Error('Notification permission was not granted.');
   let sub=await reg.pushManager.getSubscription();
   if(!sub)sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:decode(services.publicKey)});
   const next={vulnerabilities:q('pushVuln').checked,news:q('pushNews').checked,appUpdates:false,filters};
   await api('/api/subscription','POST',{subscription:sub.toJSON(),prefs:next},token(true));prefs=next;display(live?'Saved. This device will receive new alerts that match these settings.':'Saved. This device will receive matching notifications when live sending is enabled.');
  });
 });
 q('pushTest').addEventListener('click',()=>work(async()=>{await api('/api/test','POST',null,token(false));display('Push provider accepted the test. Look for a phone notification.');}));
 q('pushOff').addEventListener('click',()=>work(async()=>{await api('/api/subscription','DELETE',null,token(false));prefs=null;const sub=await reg.pushManager.getSubscription();await sub?.unsubscribe();localStorage.removeItem(key);display('Notifications turned off on this device.');}));
})();
