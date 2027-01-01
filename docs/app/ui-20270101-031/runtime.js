'use strict';
const feedURL='https://raw.githubusercontent.com/abulfateh/cyber-alerts-feed/main/alerts.json';
const healthURL='https://raw.githubusercontent.com/abulfateh/cyber-alerts-feed/main/health.json';
// Compatibility for existing KEV display helpers: the feed is authoritative.
const kevURL='',kevMap=null;
const el=$id=>document.getElementById($id);
function text(tag,value,cls=''){const n=document.createElement(tag);n.textContent=value;n.className=cls;return n}
let lastRead=0,busyLoad=null,queuedEvent='',retryCount=0,retryHandle;
async function getJSON(url,timeout=18000){
 const res=await fetch(url,{credentials:'omit',cache:'no-store',signal:AbortSignal.timeout(timeout)});
 if(!res.ok)throw Error('Service unavailable');
 return res.json();
}
// Older items live in immutable volumes named in alerts.json itself, so both always match.
const volumeCache='cyber-alerts-archive-v1',volumeItems=new Map();
let archivePartial=false;
async function readVolume(v){
 if(volumeItems.has(v.file))return volumeItems.get(v.file);
 const url=new URL(v.file,feedURL).href;
 let store,res;
 try{store=await caches.open(volumeCache);res=await store.match(url)}catch{}
 const saved=!!res;
 res??=await fetch(url,{credentials:'omit',signal:AbortSignal.timeout(30000)});
 if(!res.ok)throw Error('Archive unavailable');
 const copy=saved||!store?null:res.clone(),body=await res.json();
 if(!Array.isArray(body.items)||body.items.length!==v.records){if(saved)await store.delete(url).catch(()=>{});throw Error('Invalid archive')}
 volumeItems.set(v.file,body.items);
 if(copy)store.put(url,copy).catch(()=>{});
 return body.items;
}
// The alerts.json copy wins. Archived events that it does not carry are kept.
function mergeItem(old,item){
 const past=arr(old.events),live=arr(item.events),mine=new Map(live.map(e=>[e.id,e])),merged={...old,...item};
 if(past.every(e=>mine.has(e.id)))return merged;
 const known=new Set(past.map(e=>e.id)),at=e=>Date.parse(e.reported_at)||0;
 merged.events=[...past.map(e=>mine.get(e.id)||e),...live.filter(e=>!known.has(e.id))].sort((a,b)=>at(a)-at(b));
 return merged;
}
async function withArchive(raw){
 const list=arr(raw.archive?.volumes).filter(v=>/^archive\/alerts-\d{4}-[0-9a-f]{12}\.json$/.test(v?.file));
 archivePartial=false;
 if(!list.length)return raw;
 const parts=await Promise.all(list.map(v=>readVolume(v).catch(()=>readVolume(v)).catch(()=>{archivePartial=true;return []})));
 const names=new Set(list.map(v=>v.file));
 for(const k of [...volumeItems.keys()])if(!names.has(k))volumeItems.delete(k);
 if(!archivePartial)caches.open(volumeCache).then(async c=>{for(const q of await c.keys())if(![...names].some(n=>q.url.endsWith('/'+n)))await c.delete(q)}).catch(()=>{});
 const view=new Map(parts.flat().map(r=>[r.id,r]));
 for(const r of arr(raw.items))view.set(r.id,view.has(r.id)?mergeItem(view.get(r.id),r):r);
 const since=r=>Date.parse(r.first_reported_at)||0;
 return {...raw,items:[...view.values()].sort((a,b)=>since(b)-since(a))};
}
function newerHealth(a,b){const t=h=>Date.parse(h?.checked_at);if(!b||!Number.isFinite(t(b)))return a;if(!a||!Number.isFinite(t(a)))return b;return t(b)>t(a)?b:a}
// Official sites checked on 22 December 2026. A domain in the feed always takes precedence.
const officialSites={'bpost':'bpost.be','alwaysdata':'alwaysdata.com','freshbooks':'freshbooks.com','ivanti':'ivanti.com','pan pacific international holdings':'ppih.co.jp','japan ministry of health, labour and welfare':'mhlw.go.jp','georgia department of labor':'dol.georgia.gov','government of alberta':'alberta.ca','coinbase':'coinbase.com','au10tix':'au10tix.com','signal':'signal.org','pizza hut japan online ordering':'pizzahut.jp','alliance aviation services':'allianceairlines.com.au','latitude.sh compute platform':'latitude.sh','principal financial group (united states)':'principal.com','legal aid nsw':'legalaid.nsw.gov.au','origin energy':'originenergy.com.au','claris':'claris.com','liferay':'liferay.com','argo project':'argoproj.io','zyxel':'zyxel.com','frigate network video recorder (nvr)':'frigate.video'};
function normalize(raw){
 if(!Array.isArray(raw.items)||!raw.items.length)throw Error('Invalid feed');
 const items=[],events=Object.create(null),members=new Map(),groups=new Map();
 // A verified name and domain pair anywhere in the feed also serves records that carry only the name.
 const siteOf=new Map(),site=n=>siteOf.get(str(n).trim().toLowerCase())||'';
 const learn=o=>{const n=str(o?.name).trim().toLowerCase(),h=str(o?.domain).trim().toLowerCase();if(n&&!siteOf.has(n)&&/^(?=.{3,90}$)(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,}$/.test(h))siteOf.set(n,h)};
 for(const r of raw.items){const d=r?.display_identity||{};arr(d.affected_organizations).forEach(learn);learn(d.maker);learn(d.company)}
 for(const [n,h] of Object.entries(officialSites))if(!siteOf.has(n))siteOf.set(n,h);
 for(const r of raw.items){
  if(!['vulnerability','news'].includes(r.type))continue;
  const d=r.display_identity||{},org=arr(d.affected_organizations).map(o=>str(o)||o?.name).filter(Boolean);
  const ids=arr(r.cves).filter(x=>str(x)),list=arr(r.events).filter(e=>str(e?.id)&&Number.isFinite(Date.parse(e.reported_at)));
  if(!list.length)continue;
  const row={id:r.id,domain:str(d.affected_organizations?.[0]?.domain||site(org[0])||d.maker?.domain||d.company?.domain||site(r.product)||site(r.vendor)||site(d.maker?.name)||site(d.company?.name||d.company)).toLowerCase(),kind:r.type,ids,name:str(d.product)||str(r.product)||'',vendor:str(r.vendor)||str(d.maker?.name)||str(d.company?.name),org,severity:r.severity,events:list.map(e=>e.id)};
  const keys=['typical_exposure','exposure_detail','exploitability_status','social_trend','configuration_required','public_exploit_status'];
  for(const k of keys)row[k]=r[k];
  for(const e of list){
   const facts={...e.assessment},t=e.targeting||{};
   if(e===list.at(-1)){
    for(const [k,field] of Object.entries({typical_exposure_evidence:'typical_exposure',configuration_required_evidence:'configuration_required',exploitability_evidence:'exploitability_status',social_trend_evidence:'social_trend',public_exploit_evidence:'public_exploit_status'})){
     if(!facts[k]&&facts[field]===r[field])facts[k]=r[k];
    }
    if(facts.typical_exposure===r.typical_exposure)facts.exposure_detail??=r.exposure_detail;
    facts.affected_components??=r.affected_components;
   }
   facts.components=arr(facts.affected_components);
   events[e.id]={...e,title:e.title||r.title||'Security report',ids:arr(e.cves).length?e.cves:ids,sectors:arr(t.sectors),targetStatus:t.status,facts};
  }
  if(!ids.length||r.type!=='vulnerability'){items.push(row);continue}
  for(const id of ids){
   const subset=list.filter(e=>events[e.id].ids.includes(id)).map(e=>e.id);
   if(!subset.length)continue;
   const m=members.get(id)||{row,events:new Set()};if(ids.length===1)m.row=row;
   for(const k of subset)m.events.add(k);members.set(id,m);
  }
 }
 for(const [id,m] of members){
  const keys=[...m.events].sort(),sig=JSON.stringify(keys);
  if(!groups.has(sig))groups.set(sig,{...m.row,ids:[],events:keys});
  groups.get(sig).ids.push(id);
 }
 for(const r of groups.values()){r.id=r.ids.slice().sort().join('_');items.push(r)}
 for(const r of items)r.events.sort((a,b)=>Date.parse(events[a].reported_at)-Date.parse(events[b].reported_at));
 if(!items.length)throw Error('No usable records');
 return {items,events,health:raw.monitoring_health||null};
}
function readStatus(){
 if($('foot'))$('foot').innerHTML=button('refresh',ic('refresh-cw')+(healthOffline?'Refresh failed · Retry':'Feed synced · '+time(lastRead)+' Bahrain'),false,'syncbtn');
 if($('statusLine'))$('statusLine').textContent=healthOffline?'Refresh failed. Showing the last successful load.':'Last sync '+stamp(lastRead)+' Bahrain · '+all.length.toLocaleString('en')+' alerts'+(kevMap?'':' · KEV from feed only');
}
function redraw(){
 const old=selected,id=focusEvent?.id,entries=$('entries'),scroll=entries.scrollTop,read=$('reader').scrollTop;
 if(screen==='settings'){settings();return}
 selected=all.find(r=>r.id===old?.id);
 focusEvent=selected?.events.find(e=>e.id===id);
 if(!selected)$('workspace').classList.remove('reading');
 list();entries.scrollTop=scroll;$('reader').scrollTop=read;
}
function refresh(force=false){
 if(busyLoad)return busyLoad;
 if(!force&&all&&($('modal').open||document.hidden||document.activeElement?.id==='query'))return;
 busyLoad=(async()=>{
  const href=new URL(feedURL);href.searchParams.set('refresh',Date.now());
  const prev=data;
  try{
   const hHref=new URL(healthURL);hHref.searchParams.set('refresh',Date.now());
   const [raw,,liveHealth]=await Promise.all([getJSON(href),loadArabic(),getJSON(hHref,6500).then(h=>h&&h.schema_version===1&&h.monitoring_health&&typeof h.monitoring_health==='object'?h.monitoring_health:null).catch(()=>null)]);
   const next=normalize(await withArchive(raw));
   if(!force&&prev&&$('modal').open)return;
   const old=[data,all,now,notices];
   try{
    now=Date.now();data=next;all=data.items.map(enrich);prepare();indexArabic();startArchive();
   }catch(e){[data,all,now,notices]=old;throw e}
   if(!archivePartial)restoreSplitBookmarks();lastRead=Date.now();healthOffline=false;healthSnapshot=newerHealth(data.health,liveHealth);renderMonitoring();
   if(archivePartial)toast(arabic?'تعذّر تحميل بعض التنبيهات القديمة':'Some older alerts could not be loaded');
   if(!prev){go('feed');if(location.hash&&!queuedEvent)queueMicrotask(openById)}else redraw();
  }catch(e){
   healthOffline=true;renderMonitoring();
   if(!prev)$('entries').innerHTML='<div class="empty" role="alert">Unable to load the feed.'+button('refresh','Retry',false,'outline')+'</div>';
   if(force)toast('Unable to refresh alerts');
  }finally{collectBookmarks();busyLoad=null;readStatus();if(queuedEvent)finishRoute()}
 })();return busyLoad;
}
function route(id){
 if(!str(id)||id.length>350)return;
 clearTimeout(retryHandle);retryCount=0;queuedEvent=id;
 if($('modal').open)$('modal').close();
 if(!locate(id))refresh(true);
}
function locate(id){
 const r=all?.find(v=>v.events.some(e=>e.id===id));
 if(!r)return false;
 queuedEvent='';clearTimeout(retryHandle);
 if(screen!=='feed'||!results.some(v=>v.id===r.id)){browse={...clear(),range:'all'};go('feed')}
 if(results.indexOf(r)>=limit){limit=results.indexOf(r)+1;list()}
 select(r,r.events.find(e=>e.id===id));
 if(!mobile.matches)$('entries').querySelector('.entry[data-on=true]')?.scrollIntoView({block:'nearest'});
 return true;
}
function finishRoute(){
 if(locate(queuedEvent))return;
 if(retryCount++<2){toast('Waiting for this alert to sync…');retryHandle=setTimeout(()=>{if(queuedEvent)refresh(true)},retryCount===1?1600:4500);return}
 showModal('Alert unavailable','<p>This event could not be found in the current feed.</p>'+button('retryRoute','Retry this alert',false,'primary'));
}
function openById(){
 clearTimeout(retryHandle);queuedEvent='';
 if(location.hash.startsWith('#import=')){if(all?.length)previewImport(location.href);return}
 const id=new URLSearchParams(location.hash.slice(1)).get('event');
 if(id)route(id);else if(location.hash==='#notifications')go('settings');
 else if(location.hash==='#delivery-log'){go('settings');deliveryLog.open()}
}
// A notification can be bookmarked while the app is closed. Resolve to the same row as a normal tap.
let importingBookmarks=false;
async function collectBookmarks(){
 if(importingBookmarks||!all?.length||!('caches' in window))return;
 importingBookmarks=true;
 try{
  const store=await caches.open(pushLook.cacheName),prefix=pushLook.url('bookmark/');
  const pending=(await store.keys()).filter(k=>k.url.startsWith(prefix));
  if(!pending.length)return;
  const saved=new Set(options.saved),done=[];
  for(const request of pending){
   const id=request.url.slice(prefix.length);
   if(!/^evt-live-[A-Za-z0-9-]{1,150}$/.test(id))continue;
   const row=all.find(r=>r.events.some(e=>e.id===id));
   if(row){saved.add(row.id);done.push(request)}
  }
  if(!done.length)return;
  const before=options.saved;
  if(saved.size!==before.length){
   options.saved=[...saved];
   if(!save()){options.saved=before;toast('Browser storage unavailable');return}
   if(screen!=='settings'&&!$('modal').open)redraw();
   toast('Alert saved');
  }
  await Promise.all(done.map(req=>store.delete(req)));
 }catch{}finally{importingBookmarks=false}
}
window.addEventListener('focus',collectBookmarks);


function subscribeRoutes(){
 navigator.serviceWorker?.addEventListener('message',e=>{
  const {id,type}=e.data||{};if(!/^evt-live-[A-Za-z0-9-]{1,150}$/.test(id))return;
  if(type==='cyber-save-event'){collectBookmarks();return}
  if(type==='cyber-open-event'){
   history.replaceState(null,'',location.pathname+'#event='+encodeURIComponent(id));e.ports?.[0]?.postMessage(id);route(id);
  }else if(type==='cyber-feed-changed'){lastRead=0;refresh()}
 });
 const resume=()=>{if(!document.hidden&&Date.now()-lastRead>60000)refresh()};
 for(const evt of ['focus','online','pageshow'])window.addEventListener(evt,resume);
 document.addEventListener('visibilitychange',resume);setInterval(()=>{if(Date.now()-lastRead>=300000)refresh()},60000);
}
let sharing;
function share(r=selected,e=focusEvent||r.last){
 const translated=arabic&&!!translationFor(e)&&(arguments.length>0||originalId!==e.id);if(translated)e=localEvent(e);const url=new URL('./',location.href);if(translated)url.searchParams.set('lang','ar');url.hash='event='+encodeURIComponent(e.id);
 sharing={title:e.title,url:url.href,report:str(e.formats?.chat)||[e.title,e.summary,e.recommended_action,...arr(e.sources)].filter(Boolean).join('\n\n')};
 showModal('Share alert','<p class="bodytext wrap">'+esc(e.title)+'</p>'+(navigator.share?button('nativeShare',ic('share-2')+'Share via…',false,'option'):'')+button('copyLink',ic('link')+'Copy link',false,'option')+button('copyReport',ic('copy')+'Copy report text',false,'option'));
}
// Monitoring is read-only. Never infer synchronization from this run's discovery count.
let healthSnapshot=null,healthOffline=false;
const renderMonitoring=(()=>{
 const root=el('monitor'), nav=el('mhNav'), panel=el('mhContent'), scores=el('mhMetrics'),notice=el('mhNotice');
 const makeFormat=()=>new Intl.DateTimeFormat(arabic?'ar-BH-u-nu-latn':'en-GB',{timeZone:'Asia/Bahrain',day:'numeric',month:'short',hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
 let fmt=makeFormat();
 const ms=v=>typeof v==='string'&&/T.*(Z|[+-]\d\d:\d\d)$/i.test(v)&&Date.parse(v)<=Date.now()+60000?Date.parse(v):NaN;
 const stamp=v=>Number.isFinite(ms(v))?fmt.format(ms(v)):'Unknown';
 const num=v=>Number.isSafeInteger(v)&&v>=0?v:null;
 const show=v=>num(v)??'—';
 const labels={complete:'Complete',partial:'Partial',failed:'Failed',unknown:'Unknown',not_due:'Not due',in_progress:'In progress'};
 const status=v=>Object.hasOwn(labels,v)?labels[v]:'Unknown';
 const tone=v=>v==='complete'?'ok':v==='failed'?'bad':v==='partial'?'warn':'neutral';
 const groups={kev:'CISA KEV',national_advisories:'National advisories',vendors:'Vendor advisories',threat_intelligence:'Threat intelligence',security_news:'Security news',ransomware_breaches:'Ransomware & breaches',consumer:'Consumer security',social_trends:'Social trends'};
 let view='overview',selected=null;
 const percent=(a,b)=>num(a)===null||!num(b)||a>b?null:a===b?100:Math.min(99.9,Math.round(1000*a/b)/10);
 const pct=v=>v===null?'—':v.toFixed(1)+'%';
 function stats(h){
  const s=h?.sources||{},a=h?.synchronization||{},b=h?.completeness||{};
  const total=[s.checked,s.unavailable,s.unchecked];
  const invalid=total.every(x=>num(x)!==null)&&total.reduce((a,b)=>a+b,0)!==s.planned;
  const coverage=invalid?null:percent(s.checked,s.planned);
  const state=['complete','partial','failed'].includes(h?.coverage_status)&&!invalid&&
    (h.coverage_status!=='complete'||coverage===100)?h.coverage_status:'unknown';
  return {s,a,b,state,coverage,sync:percent(a.present,a.expected),quality:percent(b.complete,b.events)};
 }
 function pair(node,key,value,cls=''){
  const row=text('div','','mh-pair');row.append(text('span',key),text('b',value,cls));node.append(row);
 }
 function panes(node,left,right){
  const wrap=text('div','','mh-panes');node.append(wrap);
  return [left,right].map(title=>{const d=text('div','');d.append(text('h4',title));wrap.append(d);return d;});
 }
 function score(title,value,detail,color){
  const box=text('div','','mh-score'),track=text('div','','mh-track'),fill=text('i','');
  fill.style.width=(value??0)+'%';fill.style.setProperty('--fill','var(--'+color+')');
  track.append(fill);box.append(text('b',title),text('strong',pct(value)),track,text('small',detail));scores.append(box);
 }
 function summary(h){
  const {s,a,b,state,coverage,sync,quality}=stats(h),checked=ms(h?.checked_at);
  const stale=Date.now()-checked>7200000;
  const name=healthOffline?'offline':!h?'waiting':!Number.isFinite(checked)?'unknown':stale?'stale':state;
  const label=healthOffline?(h?'Refresh failed':'Unavailable'):!h?'Awaiting first report':!Number.isFinite(checked)?'Time unknown':stale?'Stale':status(state);
  root.dataset.state=name;
  if(el('mhState').textContent!==label)el('mhState').textContent=label;
  const source=el('mhSources');source.replaceChildren();
  el('mhTime').textContent=h&&Number.isFinite(checked)?'Last check · '+stamp(h.checked_at)+' AST':'';
  panel.hidden=nav.hidden=scores.hidden=!h;
  const notes=[];
  if(!h)notes.push(healthOffline?'Refresh the feed to retry.':'No monitoring report has been published yet.');
  if(h){
   if(coverage!==null){
    const bar=text('i','');bar.style.setProperty('--pct',coverage+'%');
    source.append(bar,s.checked+' of '+s.planned+' checks · '+pct(coverage));
   }else source.append('Coverage unknown');
   if(healthOffline)notes.push('Refresh failed. Showing the last loaded report.');
   if(stale)notes.push('Report over two hours old. Refresh to check for updates.');
   if(stale||healthOffline||!Number.isFinite(checked))notes.push('Last reported coverage: '+status(state)+'.');
   if(num(h.pending_over_24h)>0){
    source.append(text('b',h.pending_over_24h+' overdue','mh-overdue'));
    notes.push(h.pending_over_24h+' pending for more than 24 hours at the last check.');
   }
   if(num(h.consecutive_failures)>0)notes.push('Consecutive incomplete checks: '+h.consecutive_failures+'.');
   scores.replaceChildren();
   score('Source coverage',coverage,coverage===null?'Check totals unavailable':s.checked+' of '+s.planned+' checks · '+show(s.unavailable)+' unavailable · '+show(s.unchecked)+' unchecked',tone(state));
   score('Data synchronization',sync,sync!==null?a.present+' of '+a.expected+' due events in the feed':a.expected===0?'No events due':'No sync data reported','brand');
   score('Data completeness',quality,quality!==null?b.complete+' of '+b.events+' fully documented · 24h':b.events===0?'No live events in 24h':'No completeness data reported',quality===100?'ok':'brand');
  }
  notice.hidden=!notes.length;notice.textContent=notes.join(' ');
  notice.toggleAttribute('data-warn',!!(healthOffline||stale||num(h?.pending_over_24h)>0));
 }
 const fraction=o=>num(o?.saved)!==null&&num(o?.detected)!==null&&o.saved>o.detected?'Inconsistent':show(o?.saved)+' / '+show(o?.detected);
 function overview(h){
  const [events,queue]=panes(panel,'Latest run','Pending across runs');
  pair(events,'Newly archived',show(h.newly_archived));
  pair(events,'Recovered from backlog',show(h.recovered_records));
  pair(events,'Delayed alerts',show(h.delayed_alerts));
  pair(events,'New threats · saved / detected',fraction(h.threats));
  pair(events,'KEV additions · saved / detected',fraction(h.kev));
  pair(queue,'Outstanding',show(h.pending_records));
  pair(queue,'Over 24 hours',show(h.pending_over_24h),num(h.pending_over_24h)>0?'mh-alert':'');
  const start=ms(h.oldest_pending_at),age=Math.floor((ms(h.checked_at)-start)/60000);
  if(h.pending_records!==0){
   pair(queue,'Oldest at last check',age>=0?Math.floor(age/60)+'h '+age%60+'m':'Unknown');
   if(age>=0)pair(queue,'Pending since',stamp(h.oldest_pending_at));
   if(h.pending_reasons)queue.append(text('p',[['evidence','Evidence'],['identity','Identity'],['sync','Sync'],['other','Other']].map(([k,l])=>l+' '+show(h.pending_reasons[k])).join(' · '),'mh-foot'));
  }
  pair(queue,'Last complete check',ms(h.last_successful_check_at)>ms(h.checked_at)?'Unknown':stamp(h.last_successful_check_at));
  if(h.completeness)panel.append(text('p','Formats in the last 24h · Chat '+show(h.completeness.chat)+' / '+show(h.completeness.events)+' · Public Website '+show(h.completeness.website)+' / '+show(h.completeness.events),'mh-foot'));
  panel.append(text('p','Bahrain time (UTC+3). Recovered events were detected earlier. KEV additions may overlap with threats.','mh-foot'));
 }
 function sources(h){
  if(!h.source_groups){panel.append(text('p','The latest report contains source totals only. Group details will appear when reported.'));return;}
  const [l,r]=panes(panel,'Official & research','Discovery & trends');
  Object.entries(groups).forEach(([key,title],index)=>{
   const g=h.source_groups[key]||{},row=text('div','','mh-group');
   row.style.setProperty('--fill','var(--'+tone(g.status)+')');
   row.append(text('b',title),text('em',status(g.status)));
   const detail=g.status==='not_due'?'No checks due':show(g.checked)+' / '+show(g.planned)+' checked · '+show(g.unavailable)+' unavailable · '+show(g.unchecked)+' unchecked';
   row.append(text('small',detail+' · Failure streak '+show(g.consecutive_failures)));
   (index<4?l:r).append(row);
  });
  panel.append(text('p','Social trends are due every three hours. The other groups are checked hourly.','mh-foot'));
 }
 function review(h){
  const d=h.daily_review;
  if(!d){panel.append(text('p','No daily review has been reported yet.'));return;}
  const [windowBox,results]=panes(panel,'48-hour review','Reconciliation');
  pair(windowBox,'Status',status(d.status),d.status==='failed'?'mh-alert':'');
  pair(windowBox,'From',stamp(d.window_start));pair(windowBox,'Through',stamp(d.window_end));
  pair(windowBox,'Last completed',stamp(d.last_completed_at));
  pair(results,'Missed events found',show(d.missed_found));
  pair(results,'Missed events saved',show(d.missed_saved));
  pair(results,'KEV entries still missing',show(d.kev_missing),num(d.kev_missing)>0?'mh-alert':'');
  pair(results,'Formats repaired',show(d.formats_repaired));
  panel.append(text('p','The review starts on the first available run at or after 03:00 Bahrain time.','mh-foot'));
 }
 function historyView(h){
  const end=ms(h.checked_at),hour=3600000;
  if(!Number.isFinite(end)){panel.append(text('p','No valid report time available.'));return;}
  const points=new Map();
  for(const row of [...arr(h.history_24h),h]){
   const t=ms(row?.checked_at);
   if(t>end-24*hour&&t<=end)points.set(t,row);
  }
  const times=[...points.keys()].sort((a,b)=>b-a),head=text('div','','mh-historyHead'),choose=text('select','');
  choose.id='mhRun';choose.setAttribute('aria-label','Inspect a monitoring run in Bahrain time');
  for(const t of times)choose.add(new Option(fmt.format(t)+(t===end?' · Latest':''),String(t)));
  choose.value=String(points.has(selected)?selected:end);
  const plot=text('div','','');plot.id='mhPlot';plot.setAttribute('role','group');plot.setAttribute('aria-label','Hourly source coverage');
  head.append(text('h4','Source coverage · 24h'),choose);
  const axis=text('div','','mh-axis');axis.append(text('span',fmt.format(end-24*hour)),text('span',fmt.format(end)));
  const detail=text('div','');panel.append(head,plot,axis,text('p','Bahrain time · '+times.length+(times.length===1?' observation.':' observations.')+' Select a bar to inspect a check. Gaps indicate missing readings.','mh-muted'),detail);
  const inspect=()=>{
   const t=Number(choose.value),row=points.get(t),v=stats(row);
   plot.replaceChildren();detail.replaceChildren();
   for(const time of times){
    const m=stats(points.get(time));if(m.coverage===null)continue;
    const button=text('button',''),bar=text('i','');
    button.type='button';button.style.left=96*(1-(end-time)/(24*hour))+'%';
    button.title=fmt.format(time)+' · '+status(m.state)+' · '+pct(m.coverage);
    button.setAttribute('aria-label',button.title);button.tabIndex=-1;
    button.onclick=()=>{choose.value=String(time);choose.onchange()};
    bar.style.height=m.coverage+'%';bar.style.setProperty('--fill','var(--'+tone(m.state)+')');
    button.toggleAttribute('data-picked',t===time);button.append(bar);plot.append(button);
   }
   const [checks,archive]=panes(detail,'Selected check','Event activity');
   pair(checks,'Coverage · '+status(v.state),pct(v.coverage));
   pair(checks,'Checked / planned',show(v.s.checked)+' / '+show(v.s.planned));
   pair(checks,'Synchronization',pct(v.sync));pair(checks,'Completeness',pct(v.quality));
   pair(checks,'Consecutive failures',show(row.consecutive_failures));
   pair(archive,'Archived / from backlog',show(row.newly_archived)+' / '+show(row.recovered_records));
   pair(archive,'New threats · saved / detected',fraction(row.threats));
   pair(archive,'KEV · saved / detected',fraction(row.kev));
   pair(archive,'Pending / over 24h',show(row.pending_records)+' / '+show(row.pending_over_24h));
   pair(archive,'Delayed alerts',show(row.delayed_alerts));
  };
  choose.onchange=()=>{selected=Number(choose.value)===end?null:Number(choose.value);inspect()};inspect();
 }
 function draw(){
  const h=healthSnapshot;panel.replaceChildren();
  if(h)({overview,sources,history:historyView,review})[view](h);
 }
 nav.addEventListener('click',e=>{
  const button=e.target.closest('button[data-view]');if(!button)return;
  view=button.dataset.view;
  for(const b of nav.children)b.setAttribute('aria-pressed',String(b===button));
  draw();
 });
 function tick(){if(!document.hidden&&healthSnapshot)summary(healthSnapshot)}
 setInterval(tick,60000);document.addEventListener('visibilitychange',tick);
 return ()=>{fmt=makeFormat();summary(healthSnapshot);draw()};
})();
