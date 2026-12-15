'use strict';const device=(()=>{const key='cyber-alerts:cloudflare:device:v1',backend='https://cyber-alerts-push.ahmed-abulfateh.workers.dev/';
 const b64=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
 const decode=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-s.length%4)%4)),x=>x.charCodeAt(0));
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
  if(!res.ok)throw Object.assign(Error(j.error||'Could not contact push service.'),{status:res.status});
  return j;
 }
 let prefs=null,services,reg,ready=false,error='',pending=false,live;
 function decodePrefs(p){
  const s=clear();
  if(!p){s.kind='vulnerability';s.filters={exploitability_status:['confirmed_in_the_wild'],typical_exposure:['usually_internet_facing']};return s}
  s.kind=p.news&&p.vulnerabilities?'all':p.news?'news':'vulnerability';
  s.event=p.newAlerts===false?'updates':p.materialUpdates===false?'fresh':'all';
  const d=p.details||{};
  for(const k of ['severity','sector','kev','ransomware'])if(d[k])s.filters[k]=[k==='sector'?d[k].replace(/^status:/,''):k==='ransomware'?'known':d[k]];
  if(d.audience)s.filters.audience=d.audience;
  if(p.vulnerabilities)for(const k of componentKeys)if(arr(p.filters?.[k]).length)s.filters[k]=[...p.filters[k]];
  for(const [k,vals] of Object.entries(s.filters))if(Array.isArray(vals))for(const v of vals)if(!Object.hasOwn(fieldMap[k][2],v))fieldMap[k][2][v]=v.replace(/^sector:/,'');
  s.includeNews=!!p.news;
  return s;
 }
 function encodePrefs(s){
  const details={},filters={},f=s.filters;
  for(const k of componentKeys)if(f[k])filters[k]=[...f[k]].sort();
  if(f.audience)details.audience=f.audience;
  if(f.severity)details.severity=f.severity[0];
  if(f.sector)details.sector=f.sector[0].startsWith('sector:')?f.sector[0]:'status:'+f.sector[0];
  if(f.kev)details.kev=f.kev[0];
  if(f.ransomware)details.ransomware='confirmed';
  return {newAlerts:s.event!=='updates',materialUpdates:s.event!=='fresh',vulnerabilities:s.kind!=='news',news:s.kind==='news'||s.kind==='all'&&(!!s.includeNews||!vulnKeys.some(k=>f[k])),appUpdates:prefs?.appUpdates===true,details,filters};
 }
 function problem(s){
  if(pending)return 'Saving…';
  if(s.query.trim()||s.filters.days)return 'Push does not support search terms or KEV windows. Clear these to continue.';
  if(s.filters.severity?.length>1||s.filters.sector?.length>1||s.filters.kev?.length>1)return 'Choose one value per severity, sector or KEV status for push.';
  if(s.filters.ransomware&&services&&services.ransomwareVersion!==1)return 'This service cannot save ransomware rules.';
  if(componentKeys.some(k=>s.filters[k]?.length>100)||s.filters.vendor?.some(x=>x.length>100))return 'Reduce the number or length of selected values.';
  if(!ready)return error||'Checking this device…';
  if(!prefs&&!services.enrollment)return 'Enrollment is closed.';
  return '';
 }
 function status(){
  return error||(!ready?'Checking this device…':!prefs?'Not subscribed on this device':Notification.permission!=='granted'?'Notifications blocked in browser':live===false?'Delivery paused by service':'Subscribed on this device');
 }
 function sync(){
  if($('deviceState'))$('deviceState').innerHTML=card();
  if($('ruleIssue')&&$('modal').open)updateEditor();
 }
 async function load(){
  error='';
  try{
   if(!window.isSecureContext||!('Notification' in window)||!navigator.serviceWorker||!('PushManager' in window))throw Error('Push unavailable. On iPhone, install and open Cyber Alerts from your Home Screen.');
   reg=await Promise.race([navigator.serviceWorker.ready,new Promise((_,reject)=>setTimeout(()=>reject(Error('Notification setup is pending. Retry in Settings.')),9500))]);
   services=await api('/api/key');
   if(services.alertDetailsVersion!==1||services.alertKindsVersion!==1)throw Error('Push service version unavailable.');
   if(token(false)){
    try{prefs=(await api('/api/subscription','GET',null,token(false))).prefs}
    catch(e){if(e.status!==404)throw e;prefs=null}
   }
   options.rule=decodePrefs(prefs);ready=true;
   api('/health').then(h=>{live=h.live;sync()}).catch(()=>{});
  }catch(e){error=e.message;ready=false}
  sync();
 }
 function normalized(p){
  return JSON.stringify([p.newAlerts!==false,p.materialUpdates!==false,!!p.vulnerabilities,!!p.news,!!p.appUpdates,...['severity','sector','kev','ransomware','audience'].map(k=>p.details?.[k]||''),...componentKeys.map(k=>[...arr(p.filters?.[k])].sort())]);
 }
 async function commit(s){
  if(problem(s))return;
  const next=encodePrefs(s);pending=true;sync();
  const panel=$('ruleIssue');
  try{
   if(Notification.permission!=='granted'&&await Notification.requestPermission()!=='granted')throw Error('Allow notifications in your device settings.');
   const existing=await reg.pushManager.getSubscription();
   const sub=existing||await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:decode(services.publicKey)});
   await api('/api/subscription','POST',{subscription:sub.toJSON(),prefs:next},token(true));
   const read=(await api('/api/subscription','GET',null,token(false))).prefs;
   if(!read||normalized(read)!==normalized(next))throw Error('Could not verify the saved rule. Refresh your settings.');
   prefs=read;options.rule=decodePrefs(read);
   if(panel===$('ruleIssue'))$('modal').close();
   toast('Notification rule verified');
  }catch(e){if(panel)panel.dataset.error=e.message}
  finally{pending=false;sync()}
 }
 async function manage(action){
  if(pending)return;
  try{
   if(action==='reloadDevice'){await load();return}
   if(!prefs||!token(false))return;
   pending=true;
   if(action==='testDevice'){await api('/api/test','POST',null,token(false));toast('Test requested')}
   if(action==='offDevice'){
    await api('/api/subscription','DELETE',null,token(false));prefs=null;
    const sub=await reg.pushManager.getSubscription();await sub?.unsubscribe();localStorage.removeItem(key);options.rule=decodePrefs(null);toast('Notifications off');
   }
  }catch(e){toast(e.message)}
  finally{pending=false;sync()}
 }
 function card(){
  return '<div class="split"><div class="grow"><b>'+esc(status())+'</b><small>'+matchingEvents().length+' matching events · Last 7 days</small></div>'+button('inbox','Matches',false,'outline')+'</div><div class="split"><div class="grow"><b>'+(prefs?'Device rule':'Suggested rule')+'</b><small class="wrap">'+esc(describe(options.rule))+'</small></div>'+button('editPush',ic('sliders-horizontal')+'Edit',false,'outline')+'</div><div class="split deviceOps">'+button('notify','Use alert filters',true)+(prefs?button('testDevice','Test')+button('confirmOff','Turn off'):error?button('reloadDevice','Retry'):'')+'</div>';
 }
 return {load,card,commit,problem,manage,decodePrefs,encodePrefs,buttonLabel:()=>prefs?'Save rule':'Enable push'};
})();
