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
 let loaded=false;
 function unavailable(){
  if(pending)return 'Saving changes…';
  if(!loaded)return 'Checking this device…';
  if(!ready)return error||'Push service unavailable.';
  if(services.profilesVersion!==1)return 'Refresh to load the latest push service.';
  if(!prefs&&!services.enrollment)return 'New enrollment is closed.';
  return '';
 }
 function status(){
  return error||(!ready?'Checking this device…':!prefs?'Not subscribed':Notification.permission!=='granted'?'Notifications blocked':live===false?'Delivery paused by service':'Subscribed on this device');
 }
 function sync(){
  if($('deviceState'))$('deviceState').innerHTML=card();
  syncImport();
  if($('ruleIssue')&&$('modal').open)updateEditor();
 }
 function restore(){
  options.rule=decodePrefs(prefs);
  if(prefs){
   profileSet=prefs.profileSet?clone(prefs.profileSet):{rev:0,profiles:[{id:'legacy',legacy:true,name:'Original rule',enabled:!!(prefs.news||prefs.vulnerabilities)}],groups:[]};
  }else if(!profileSet.rev){
   try{profileSet=JSON.parse(localStorage.getItem(draftKey))||profileSet}catch{}
  }
  for(const p of profileSet.profiles)registerValues(ruleOf(p));
 }
 async function load(){
  if(pending)return;
  error='';ready=false;loaded=false;sync();
  try{
   if(!window.isSecureContext||!('Notification' in window)||!navigator.serviceWorker||!('PushManager' in window))throw Error('Push is unavailable here. On iPhone, open the installed app.');
   reg=await Promise.race([navigator.serviceWorker.ready,new Promise((_,reject)=>setTimeout(()=>reject(Error('Push setup pending. Retry in Settings.')),9500))]);
   services=await api('/api/key');
   if(services.alertDetailsVersion!==1||services.alertKindsVersion!==1)throw Error('Push service version unavailable.');
   if(token(false)){
    try{prefs=(await api('/api/subscription','GET',null,token(false))).prefs}
    catch(e){if(e.status!==404)throw e;prefs=null}
   }else prefs=null;
   restore();ready=true;
   api('/health').then(h=>{live=h.live;sync()}).catch(()=>{});
  }catch(e){error=e.message;ready=false;if(!prefs&&!profileSet.rev)restore()}
  loaded=true;sync();
 }
 function stable(obj){
  if(Array.isArray(obj))return obj.map(stable);
  if(obj&&typeof obj==='object')return Object.fromEntries(Object.keys(obj).sort().map(k=>[k,stable(obj[k])]));
  return obj;
 }
 async function commit(set){
  if(!loaded||pending)throw Error(unavailable());
  if(set.profiles.length>64||set.groups.length>32)throw Error('This device supports up to 64 profiles and 32 groups.');
  if(!prefs&&!activeProfiles(set).length&&!set.rev){
   if(token(false)&&!ready)throw Error('Reload device settings before importing or saving.');
   localStorage.setItem(draftKey,JSON.stringify(set));profileSet=set;sync();return;
  }
  if(unavailable())throw Error(unavailable());
  const next={...(prefs||{vulnerabilities:true,news:false,appUpdates:false,newAlerts:true,materialUpdates:true,filters:{}}),profileSet:set};
  if(new TextEncoder().encode(JSON.stringify(next)).length>44000)throw Error('These profiles are too large. Reduce the number of selections.');
  pending=true;
  try{
   if(!prefs&&Notification.permission!=='granted'&&await Notification.requestPermission()!=='granted')throw Error('Enable notifications in your browser settings.');
   const existing=await reg.pushManager.getSubscription();
   if(prefs&&!existing)throw Error('Device subscription missing. Reopen the installed app to reconnect.');
   const sub=existing||await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:decode(services.publicKey)});
   await api('/api/subscription','POST',{subscription:sub.toJSON(),prefs:next},token(true));
   const read=(await api('/api/subscription','GET',null,token(false))).prefs;
   if(!read?.profileSet||JSON.stringify(stable(read.profileSet))!==JSON.stringify(stable({...set,rev:set.rev+1})))throw Error('Save could not be verified. Reload before editing.');
   prefs=read;restore();try{localStorage.removeItem(draftKey)}catch{}
  }finally{pending=false;sync()}
 }
 async function manage(action){
  if(pending)return;
  try{
   if(action==='reloadDevice'){await load();return}
   if(!prefs||!token(false))return;
   pending=true;
   if(action==='testDevice'){await api('/api/test','POST',null,token(false));toast('Test requested')}
   if(action==='offDevice'){
    const draft=clone(profileSet);draft.rev=0;draft.profiles=draft.profiles.map(p=>({id:p.id,name:p.name,enabled:false,rule:compactRule(ruleOf(p))}));
    localStorage.setItem(draftKey,JSON.stringify(draft));
    await api('/api/subscription','DELETE',null,token(false));prefs=null;profileSet=draft;
    const sub=await reg.pushManager.getSubscription();await sub?.unsubscribe();localStorage.removeItem(key);options.rule=decodePrefs(null);toast('Profiles saved locally. Notifications off.');
   }
  }catch(e){toast(e.message)}
  finally{pending=false;sync()}
 }
 function card(){return profileManager(status(),!!prefs,ready,loaded)}
 return {load,card,commit,manage,decodePrefs,sync,unavailable,subscribed:()=>!!prefs,isLoaded:()=>loaded};
})();
