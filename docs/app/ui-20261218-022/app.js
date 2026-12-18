'use strict';
const $=id=>document.getElementById(id),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]);
const ic=n=>'<svg class="icon" aria-hidden="true" viewBox="0 0 24 24">'+(icons[n]||icons.activity)+'</svg>';
const control=(action,icon,label,on=false)=>'<button class="round" data-do="'+action+'" title="'+label+'" aria-label="'+label+'" data-on="'+on+'">'+ic(icon)+'</button>';
const button=(action,label,on=false,cls='')=>'<button class="'+cls+'" data-do="'+esc(action)+'" data-on="'+on+'">'+label+'</button>';
const fact=(k,v)=>v?'<div class="fact"><small>'+esc(k)+'</small>'+esc(v)+'</div>':'';
const tz='Asia/Bahrain',formatters=new Map();
function fmt(d,options){
 const locale=arabic?'ar-BH-u-nu-latn':'en-GB',key=locale+JSON.stringify(options);
 if(!formatters.has(key))formatters.set(key,new Intl.DateTimeFormat(locale,{timeZone:tz,...options}));
 return formatters.get(key).format(new Date(d));
}
const date=d=>fmt(d,{day:'numeric',month:'short'}),time=d=>fmt(d,{hour:'2-digit',minute:'2-digit',hourCycle:'h23'}),stamp=d=>date(d)+' · '+time(d);
const arr=x=>Array.isArray(x)?x:[],str=x=>typeof x==='string'?x:'',words=x=>str(x).toLowerCase().normalize('NFKC').replace(/[\u064b-\u065f\u0640\u0670]/g,'').replace(/[^\p{L}\p{N}]+/gu,' ').trim(),nice=x=>str(x).replace(/_/g,' ').replace(/^./,v=>v.toUpperCase()),join=(a)=>arr(a).map(v=>typeof v==='string'?v:v?.name||v?.sector).filter(Boolean).join(', ');
const init={theme:'dark',saved:[],views:[]};
let options={...init};try{Object.assign(options,JSON.parse(localStorage.getItem('cyber-alerts:workspace:v2')))}catch{}
const save=()=>{try{localStorage.setItem('cyber-alerts:workspace:v2',JSON.stringify({saved:options.saved,views:options.views,theme:options.theme}));return true}catch{return false}};
const mobile=matchMedia('(max-width:800px)');
let data,brands,all=[],now,screen='feed',selected,openTab='Overview',focusEvent,format='chat',limit=30,results=[],toastTimer,copyValue='';
function toast(msg){clearTimeout(toastTimer);$('toast').hidden=false;$('toast').textContent=msg;toastTimer=setTimeout(()=>$('toast').hidden=true,2100)}
const shortNames={'CVE-2026-142748':'Microsoft IIS','CVE-2026-145705':'Windows HTTP.sys','CVE-2026-142383':'Fortinet FortiWeb','CVE-2026-140097':'Vite','CVE-2026-0342':'Palo Alto Networks','news-1umnnms':'European Union','news-ohw10m':'HashiCorp Terraform','news-1542zun':'Woolworths Group'};
function display(r){
 const base=shortNames[r.id]||(r.id.includes('CVE-2026-130604')?'Progress ShareFile':r.name.includes('Firefox add-ons')?'Mozilla Firefox':r.kind==='news'?(r.org[0]||r.vendor||r.name):r.name)||r.vendor||r.last.product||r.last.type||'Security report';
 return base.split(/ [|—;] /)[0].slice(0,100);
}
function logo(r,big=false){
 const label=r.label;
 let key=label.startsWith('Mozilla Firefox')?'firefoxbrowser':label.startsWith('European Union')?'europeanunion':label.startsWith('HashiCorp')?'terraform':label.startsWith('Progress')?'progress':label.startsWith('Fortinet')?'fortinet':label.startsWith('Palo Alto')?'paloaltonetworks':label==='Vite'?'vite':Object.keys(brands).find(x=>label===x||label.startsWith(x+' '))||(r.kind==='vulnerability'?r.vendor:'');
 const fallback=esc(label.split(/\s+/).slice(0,2).map(s=>s[0]).join('').toUpperCase());
 const pic=brands[key]||brands[r.name]||brands[r.vendor]||(/^(?=.{3,90}$)(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,}$/.test(r.domain)?'https://www.google.com/s2/favicons?domain='+r.domain+'&sz=64':'');
 let content=pic?'<img loading="lazy" referrerpolicy="no-referrer" alt="" data-fallback="'+fallback+'" src="'+esc(pic)+'">':fallback;
 if(key==='Microsoft'||label==='Windows HTTP.sys')content='<svg viewBox="0 0 21 21"><path fill="#f35325" d="M0 0h10v10H0z"/><path fill="#81bc06" d="M11 0h10v10H11z"/><path fill="#05a6f0" d="M0 11h10v10H0z"/><path fill="#ffba08" d="M11 11h10v10H11z"/></svg>';
 if(key==='vite')content='<svg viewBox="0 0 30 28"><path fill="#8973ff" d="M0 3l15 24L30 3 15 6Z"/><path fill="#ffbe00" d="M13 2 23 0l-5 10 4-1-10 16 2-11-4 1Z"/></svg>';
 return '<span class="logo '+(big?'big ':'')+(content.startsWith('<')?'':'letter')+'">'+content+'</span>';
}
function enrich(r,i){
 r.n=i;r.events=r.events.map(id=>data.events[id]);r.last=r.events.at(-1);r.first=r.events[0];r.updated=r.events.length>1;r.t=Date.parse(r.last.reported_at);r.age=(now-r.t)/36e5;r.label=display(r);r.vuln=r.kind==='vulnerability';
 const e=r.last;r.score=typeof e.cvss==='number'?e.cvss:null;
 r.level=r.vuln?((str(e.severity)||str(r.severity)).match(/\b(critical|high|medium|important|low)\b/i)?.[1]?.toLowerCase()||(r.score?(r.score>=9?'critical':r.score>=7?'high':r.score>=4?'medium':'low') :'')):'';
 const kevs=new Map();for(const v of r.events)for(const k of arr(v.kev))if(r.ids.includes(k.cve))kevs.set(k.cve,k);
 r.kev=(kevMap?r.ids.map(id=>kevMap.get(id)).filter(Boolean):[...kevs.values()]).filter(k=>k.status==='listed');r.known=r.kev.some(k=>k.known_ransomware_campaign_use==='Known');
 r.confirmed=(e.facts.exploitability_status||r.exploitability_status)==='confirmed_in_the_wild'||!!r.kev.length;
 r.priority=(r.confirmed?7:0)+(r.kev.length?3:0)+(r.known?3:0)+(r.score||({critical:9,high:7,important:7,medium:5}[r.level]||0));
 r.index=' '+words([r.label,r.name,r.vendor,r.id,...r.ids,...r.org,...r.events.flatMap(ev=>[ev.id,ev.title,ev.summary,ev.product,ev.relevant_audience,join(ev.affected_technologies),join(ev.sectors)])].join(' '))+' ';
 return r;
}
function languageButton(){
 const label=arabic?'Switch to English':'التبديل إلى العربية';
 return '<button type="button" class="langSwitch" data-do="language" translate="no" lang="'+(arabic?'en':'ar')+'" title="'+label+'" aria-label="'+label+'">'+ic('globe-2')+'<span>'+(arabic?'English':'العربية')+'</span></button>';
}
function header(){
 document.documentElement.classList.toggle('light',options.theme==='light');
 const mark='ui-20261215-008/ca'+(options.theme==='light'?'-light':'')+'.svg';document.querySelector('meta[name=theme-color]').content=options.theme==='light'?'#ffffff':'#101119';
 const logoImage=document.querySelector('#brand img');
 if(logoImage.getAttribute('src')!==mark){logoImage.src=mark;$('tabIcon').href=mark}
 $('nav').innerHTML=[['feed','activity','Alerts'],['saved','bookmark','Saved'],['settings','settings','Settings']].map(([k,i,n])=>button(k,ic(i)+n,k===screen)).join('');
 $('utilities').innerHTML='<button class="find" data-do="search" aria-label="Search alerts">'+ic('search')+'<span>Search</span><kbd>/</kbd></button>'+languageButton()+control('theme',options.theme==='dark'?'sun':'moon','Switch theme')+control('inbox','bell','Notification matches');
}
function rowTime(ev){return ((date(ev.reported_at)===date(now))?time(ev.reported_at):date(ev.reported_at))}
function matchLevel(r,e){
 const levels=matchedParts(r,e).flatMap(p=>p.bands).filter(v=>!state.filters.severity||state.filters.severity.includes(v));
 return ['critical','high','important','medium','moderate','low','informational'].find(v=>levels.includes(v));
}
function row(r){
 const active=selected===r,ev=matchedParts(r,r.last).length?r.last:matchTitle(r)||r.last,update=ev!==r.first,level=matchLevel(r,ev)||r.level;
 const main=button('pick:'+r.n,logo(r)+'<span class="grow"><span class="split"><b>'+esc(r.label)+'</b><time>'+rowTime(ev)+'</time></span><span class="headline">'+esc(localEvent(ev).title)+'</span><span class="labels">'+(level?'<span class="tag '+level+'"><i class="dot"></i>'+nice(level)+'</span>':r.vuln?'<span class="tag">Vulnerability</span>':'<span class="tag blue">News</span>')+(r.vuln&&r.ids.length?'<span class="mono">'+(r.ids.length===1?esc(r.ids[0]):r.ids.length+' CVEs')+'</span>':'')+'<span class="pair flag '+(update?'accent':'green')+'">'+(update?ic('history')+'Updated':'New')+'</span></span>'+glance(r,ev)+matchLabel(r,ev)+'</span>',active,'entry');
 const title=esc(r.label);
 return '<div class="listRow">'+main+'<div class="rowActions">'+saveControl(r,'rowBook:'+r.n)+control('rowShare:'+r.n,'share-2','Share '+title)+'</div></div>';
}
function matchTitle(r){let q=words(state.query);if(!q)return null;return r.events.slice().reverse().find(e=>(' '+words(e.title+' '+(translationFor(e)?.title||''))+' ').includes(' '+q+' '))}
function updateRangeLabel(){
 if(screen!=='saved'){
  $('range').innerHTML=ic('calendar-days')+esc(rangeName(state))+ic('chevron-down');
  $('resultCount').textContent=results.length.toLocaleString('en');
 }
}
function list(reset=false,append=false){
 results=findRows();const q=words(state.query);
 let suggest='';
 if(/^[a-z]{3,6}$/.test(q)){
  const candidates=new Set();
  for(const r of all.filter(r=>r.age<=168)){
   for(const name of r.last.title.match(/\b[A-Z]{4,7}\b/g)||[]){
    if(name.length===q.length+1&&[...name].some((_,i)=>words(name.slice(0,i)+name.slice(i+1))===q))candidates.add(name);
   }
  }
  if(candidates.size===1)suggest=[...candidates][0];
 }
 const fallback=suggest&&!results.length;
 if(fallback)results=findRows(suggest);
 if(reset||!results.includes(selected)){selected=results[0];openTab='Overview';focusEvent=selected&&matchTitle(selected)}
 updateRangeLabel();
  $('entries').innerHTML=(screen==='saved'?savedViews():'')+(suggest?button('suggest:'+suggest,(fallback?'Showing matches for ':'Did you mean ')+'<b>'+suggest+'</b>'+(fallback?'':'?'),true,'load'):'')+results.slice(0,limit).map(row).join('')+(!results.length?'<div class="empty">'+ic('inbox')+'<strong>'+(screen==='saved'?'No bookmarks yet':'No matches')+'</strong>'+(screen==='saved'?button('feed','Browse alerts',false,'outline'):button('reset','Show all alerts',false,'outline'))+'</div>':results.length>limit?button('more','Load more alerts',true,'load'):'');
 if(!append)$('entries').scrollTop=0;
 if(!append)reader();
}
// The mobile list and its reader stay mounted. For replaced content capture
// both sides of the change, leaving controls outside the moving region live.
const reducedMotion=matchMedia('(prefers-reduced-motion: reduce)');
let currentMotion;
function finishNavigation(){
 if(!currentMotion)return;
 const prev=currentMotion;
 currentMotion=null;
 prev.transition.skipTransition();
 prev.apply();
 delete document.documentElement.dataset.motion;
}
function moveContent(kind,direction,update){
 const root=document.documentElement;
 if(reducedMotion.matches||!document.startViewTransition){
  update();
  return;
 }
 const rtl=arabic?-1:1;
 const side=direction*rtl;
 root.dataset.motion=kind;
 root.style.setProperty('--push-from',side*100+'%');
 root.style.setProperty('--push-to',-side*24+'%');
 root.style.setProperty('--drift',side*(kind==='section'?34:18)+'px');
 let applied=false;
 const apply=()=>{if(!applied){applied=true;update()}};
 const transition=document.startViewTransition(apply);
 currentMotion={transition,apply};
 transition.ready.catch(()=>{}); // A second selection can interrupt the first.
 const done=()=>{
  if(currentMotion?.transition!==transition)return;
  currentMotion=null;
  delete root.dataset.motion;
 };
 transition.finished.then(done,done);
}
let travelTimer;
function travel(){
 if(!mobile.matches||reducedMotion.matches)return;
 const workspace=$('workspace');
 workspace.classList.add('travelling');
 clearTimeout(travelTimer);
 travelTimer=setTimeout(()=>workspace.classList.remove('travelling'),410);
}
function navigate(action){
 finishNavigation();
 const [op,key]=action.split(':');
 const next=op==='home'?'feed':op;
 const pages=['feed','saved','settings'];
 const inReader=mobile.matches&&$('workspace').classList.contains('reading');
 if(op==='pick'||op==='back'||(screen===next&&inReader))travel();
 else if(pages.includes(next)||op==='language')$('workspace').classList.remove('travelling');
 if(screen===next&&inReader)return handle('back');
 const update=()=>handle(action);
 if(op==='kind'){
  if(key===state.kind)return;
  const index=k=>alertKinds.findIndex(([kind])=>kind===k);
  return moveContent('kind',Math.sign(index(key)-index(state.kind)),update);
 }
 if(op==='language')return moveContent('language',1,update);
 if(pages.includes(next)&&next!==screen&&!$('modal').open){
  return moveContent('section',Math.sign(pages.indexOf(next)-pages.indexOf(screen)),update);
 }
 if(op==='pick'&&!mobile.matches&&all[key]!==selected){
  const difference=results.indexOf(all[key])-results.indexOf(selected);
  return moveContent('report',Math.sign(difference)||1,update);
 }
 if(op==='tab'&&openTab!==key){
  const tabs=['Overview','Timeline','Sources','Formats'];
  return moveContent('tab',Math.sign(tabs.indexOf(key)-tabs.indexOf(openTab)),update);
 }
 if(op==='fmt'&&format!==key)return moveContent('tab',key==='chat'?-1:1,update);
 if(op==='event'||op==='latest'||op==='original')return moveContent('report',op==='event'?1:-1,update);
 update();
}
function closeReport(){
 const workspace=$('workspace');
 if(!workspace.classList.contains('reading'))return;
 workspace.classList.remove('reading');
 if(mobile.matches){
  $('entries').scrollTop=railScroll;
  $('entries').querySelector('.entry[data-on=true]')?.focus({preventScroll:true});
 }
}
let railScroll=0;
function tabContent(r,e){
 return openTab==='Overview'?summary(r,e):openTab==='Sources'?links(e):openTab==='Timeline'?timeline(r):formats(e);
}
function reportLanguage(e){
 if(arabic)for(const n of $('reader').querySelectorAll('.report h1,.bodytext,pre'))n.lang=(originalId===e.id||!translationFor(e))?'en':'ar';
}
function updateTab(animate=false){
 const article=$('reader'),area=article.querySelector('.tabbody'),e=focusEvent||selected.last;
 // Short tabs must not pull the header down when the user has scrolled.
 if(animate&&article.scrollTop){
  const top=area.getBoundingClientRect().top-article.getBoundingClientRect().top;
  area.style.minHeight=Math.max(0,article.clientHeight-Math.max(0,top))+'px';
 }else if(animate)area.style.minHeight='';
 area.innerHTML=tabContent(selected,e);
 reportLanguage(e);
}
function switchTab(key){
 if(key===openTab)return;
 const bar=$('reader').querySelector('.tabs');
 const prev=bar.querySelector('[data-on=true]'),next=bar.querySelector('[data-do="tab:'+key+'"]');
 if(!next)return;
 if(!reducedMotion.matches){
  const a=prev.getBoundingClientRect(),b=next.getBoundingClientRect();
  if(b.width){
   next.classList.add('moved');
   next.style.setProperty('--tab-x',(a.left-b.left)+'px');
   next.style.setProperty('--tab-scale',a.width/b.width);
  }
 }
 prev.dataset.on='false';next.dataset.on='true';openTab=key;
 updateTab(true);
}
function select(r,e){
 if(!$('workspace').classList.contains('reading')||!mobile.matches)railScroll=$('entries').scrollTop;
 originalId='';selected=r;focusEvent=e||matchTitle(r);openTab='Overview';$('workspace').classList.add('reading');
 for(let b of $('entries').querySelectorAll('.entry'))b.dataset.on=b.dataset.do==='pick:'+r.n;
 reader();$('reader').focus({preventScroll:true});
}
function go(where,search=false){
 screen=where;document.body.dataset.screen=where;state=where==='saved'?{...clear(),range:'all'}:browse;header();$('settings').hidden=where!=='settings';$('workspace').hidden=where==='settings';$('workspace').classList.remove('reading');
 if(where==='settings'){settings();$('settings').scrollTop=0;return}

 limit=30;tools();list(true);if(search)$('query').focus();
}

function waves(){
 let art='<svg class="art" viewBox="0 0 480 200" preserveAspectRatio="none"><defs><linearGradient id="wave"><stop stop-color="currentColor" stop-opacity="0"/><stop offset=".55" stop-color="currentColor" stop-opacity=".48"/><stop offset="1" stop-color="currentColor" stop-opacity=".72"/></linearGradient></defs>';
 for(let i=0;i<35;i++)art+='<path fill="none" stroke="url(#wave)" stroke-width=".85" d="M0 '+(8+i*3)+' C120 '+(150+i*3)+' 155 '+(-152+i*7)+' 300 '+(11+i*2.8)+' S432 '+(70-i*1.35)+' 510 '+(14+i*1.25)+'"/>';
 return art+'</svg>';
}
// Both timestamps represent Bahrain calendar dates at UTC midnight.
function kevOverdue(total,today){
 const start=today-total*86400000;
 const from=new Date(start),end=new Date(today);
 const year=from.getUTCFullYear(),month=from.getUTCMonth(),day=from.getUTCDate();
 // Always anchor to the original day, clamping only in shorter months.
 function anniversary(n){
  const last=new Date(Date.UTC(year,month+n+1,0)).getUTCDate();
  return Date.UTC(year,month+n,Math.min(day,last));
 }
 let months=(end.getUTCFullYear()-year)*12+end.getUTCMonth()-month;
 if(anniversary(months)>today)months--;
 const parts=[[Math.floor(months/12),'year','y'],[months%12,'month','mo'],[(today-anniversary(months))/86400000,'day','d']].filter(([n])=>n);
 const label=arabic?'مدة التأخير':'Overdue';
 const title=arabic?'إجمالي أيام التأخير '+total:total+(total===1?' day':' days')+' overdue';
 const full=parts.map(([n,unit])=>{
  const value=new Intl.NumberFormat(arabic?'ar-BH-u-nu-latn':'en',{style:'unit',unit,unitDisplay:'long'}).format(n);
  return value.replace(/ /g,'\u00a0');
 }).join(arabic?' و':', ');
 const short=arabic||months===0?full:parts.map(([n,,suffix])=>n+suffix).join(' ');
 return '<span title="'+title+'">'+label+'<br><span class="long-time">'+full+'</span><span class="short-time">'+short+'</span></span>';
}
function metrics(r,e){
 if(!r.vuln)return '';
 const current=e===r.last,score=typeof e.cvss==='number'?e.cvss:null,level=current?(matchLevel(r,e)||r.level):str(e.severity).split(' ')[0].toLowerCase(),{listed:kev,k,out,confirmed,demo}=assess(r,e);
 const due=Date.parse(k?.current_due_date||k?.due_date);
 const today=Date.parse(new Date(now+10800000).toISOString().slice(0,10));
 const days=Number.isFinite(due)?Math.round((due-today)/86400000):null;

 const sev=['critical','high','low','medium','important'].includes(level)?level:'';
 const gauge=score!==null?'<span class="gauge '+sev+'"><svg viewBox="0 0 50 50"><circle cx="25" cy="25" r="22" fill="none" stroke="var(--lines)" stroke-width="4"/><circle cx="25" cy="25" r="22" fill="none" stroke="currentColor" stroke-width="4" stroke-linecap="round" pathLength="100" stroke-dasharray="'+score*10+' 100"/></svg>'+score.toFixed(1)+'</span>':'';
 const verdict=days===null?(kev.length?'Listed':out?'Not listed':'Unverified'):days===0?'Due today':days>0?days+(days===1?' day':' days')+' left':'';
 const timing=days<0?kevOverdue(-days,today):'<span class="long-time">'+verdict+'</span><span class="short-time">'+verdict.replace(/ days?/,'d')+'</span>';
 return '<div class="metrics"><div class="metric">'+gauge+'<div><span class="label">'+(gauge?(r.ids.length>1?'Top CVSS':'CVSS score'):'Severity')+'</span><b class="'+sev+'">'+(nice(sev)||'Unrated')+'<span class="score-text">'+(score?' '+score:'')+'</span></b></div></div><div class="metric"><div><span class="label">'+ic('target')+'Exploitation</span><b class="'+(confirmed?'red':'')+'">'+(confirmed?'Confirmed':demo?'Demo only':'Unverified')+'</b></div></div><div class="metric"><div><span class="label">'+ic('calendar-days')+'CISA KEV'+(Number.isInteger(k?.current_window_days)?' · '+k.current_window_days+'d':'')+'</span><b class="'+(days!==null&&days<1?'amber':'')+'">'+timing+'</b></div></div></div>';
}
function guidanceView(r,e,t,action){
 if(!r.vuln)return {copy:action,html:action?'<p class="bodytext">'+esc(action)+'</p>':''};
 const ar=arabic&&t!==e,lang=ar?'ar':'en';
 const post=e.post_patch,labels={
 required:ar?'خطوة مطلوبة لتفعيل الإصلاح':'Required to activate the fix',
 conditional:ar?'خطوة تعتمد على إعدادات النظام':'Applies in specific configurations',
 not_required:ar?'لا يلزم إعادة التشغيل':'No restart required'
 };
 const postTitle=post&&Object.prototype.hasOwnProperty.call(labels,post.status)?labels[post.status]:'';
 const valid=postTitle&&typeof post.source==='string'&&/^https:\/\/[^\s]+$/i.test(post.source)&&arr(e.sources).includes(post.source)&&typeof post[lang]==='string'&&post[lang].trim();
 let copy=action,main=action,prior='',extra='';
 const activation=ar?'\n\nتفعيل الإصلاح والتحقّق منه\n':'\n\nActivation and verification\n';
 const exposure=ar?'\n\nفحص التعرّض السابق\n':'\n\nPrior exposure review\n';
 const block=(tone,title,body,link='')=>'<div class="remedy-note '+tone+'" role="note" translate="no" lang="'+lang+'" dir="'+(ar?'rtl':'ltr')+'"><strong>'+esc(title)+'</strong><p>'+esc(body)+'</p>'+link+'</div>';
 if(valid){
  const detail=post[lang].trim(),suffix=activation+detail;
  if(main.endsWith(suffix))main=main.slice(0,-suffix.length);
  else if(!main.includes(detail))copy+=suffix;
  if(!main.includes(detail))extra=block('activation '+post.status,postTitle,detail,'<a href="'+esc(post.source)+'" target="_blank" rel="noopener noreferrer">'+(ar?'تعليمات المورّد':'Vendor guidance')+ic('external-link')+'</a>');
 }
 const start=main.lastIndexOf(exposure);
 if(start>=0){
  prior=main.slice(start+exposure.length);main=main.slice(0,start);
 }else{
  const scoped=arr(e.kev).some(k=>k.status==='listed'&&(!arr(e.ids).length||e.ids.includes(k.cve)));
  const confirmed=e.facts?.exploitability_status==='confirmed_exploitation'||
  (e.facts?.exploitability_status==='confirmed_in_the_wild'&&!!e.facts?.exploitability_evidence?.notes);
  if(scoped||confirmed){
   prior=ar?'إن كان النظام معرّضاً، فراجع سجلات فترة التعرّض. التحديث وغياب المؤشرات لا يستبعدان اختراقاً سابقاً. عند الاشتباه احفظ الأدلة ونسّق الاحتواء دون تأخير المعالجة العاجلة.':'If the system was exposed, review logs for that period. Neither patching nor a lack of indicators rules out prior compromise. Preserve evidence and coordinate containment if suspicious, without delaying urgent remediation.';
   copy=main+exposure+prior+copy.slice(main.length);
  }
 }
 const review=prior?block('exposure',ar?'تحقّق من احتمال اختراق سابق':'Check for prior compromise',prior):'';
 return {copy:copy.trim(),html:(main?'<p class="bodytext" dir="auto">'+esc(main)+'</p>':'')+review+extra};
}
function summary(r,e){
 const translated=localEvent(e,true),action=str(translated.recommended_action).replace(/^1\. (?![\s\S]*\n2\.)/,''),view=guidanceView(r,e,translated,action);copyValue=view.copy;
 const kev=e===r.last?r.kev:arr(e.kev).filter(x=>x.status==='listed');
 const body=str(translated.summary);
 const technical=fact('Affected technology',join(e.affected_technologies)||e.product||r.name)+fact('Audience',translated.relevant_audience)+fact('Target sectors',join(e.sectors))+fact('Organizations',join(r.org));
 return metrics(r,e)+signals(r,e)+(body?'<section class="section"><h3>Summary</h3><p class="bodytext">'+esc(body)+'</p></section>':'')+
 (view.html?'<section class="actionbox"><div class="split"><h3 class="line">'+ic('shield-check')+(r.vuln?(arabic?'إجراءات المعالجة والتخفيف العاجلة':'Mitigation &amp; Immediate Actions'):'Recommended action')+'</h3><button class="mini" data-do="copyAction" aria-label="Copy action">'+ic('copy')+'</button></div>'+view.html+'</section>':'')+
 (arr(e.cve_assessments).length?'<details open><summary>Vulnerabilities ('+e.cve_assessments.length+')'+ic('chevron-down')+'</summary>'+e.cve_assessments.map(c=>'<div class="split ref"><span class="mono">'+esc(c.cve)+'</span><span>'+esc(c.severity)+' · '+esc(c.cvss)+'<small>'+esc(c.affected_versions)+'</small></span></div>').join('')+'</details>':'')+
 (technical?'<details><summary><span class="pair">'+ic('layers')+'Affected systems &amp; context</span>'+ic('chevron-down')+'</summary><div class="facts">'+technical+'</div></details>':'')+
 (kev.length?'<details><summary><span class="pair">'+ic('calendar-days')+'CISA remediation window</span><span class="pair">'+(kev[0].current_window_days!=null?'<small>'+esc(kev[0].current_window_days)+' days</small>':'')+ic('chevron-down')+'</span></summary>'+kev.map(k=>'<div class="facts">'+fact('CVE',k.cve)+fact('Ransomware use',k.known_ransomware_campaign_use)+fact('Added',k.date_added)+fact('Due date',k.current_due_date||k.due_date)+'</div>').join('')+'<p class="small">Deadlines apply to US federal civilian agencies.</p></details>':'');
}
function timeline(r){
 return '<div class="timeline">'+r.events.slice().reverse().map((e,i)=>'<div class="point">'+button('event:'+r.events.indexOf(e),'<small>'+stamp(e.reported_at)+' · '+(i===r.events.length-1?'First report':esc(localEvent(e,true).type))+'</small>'+esc(localEvent(e,true).title),e===(focusEvent||r.last))+'</div>').join('')+'</div>';
}
function links(e){
 const refs=arr(e.sources).filter(s=>str(s).startsWith('https://'));
 if(!refs.length)return '<p class="bodytext">No linked sources for this report.</p>';
 return refs.map(s=>{try{const u=new URL(s);return '<a class="ref" target="_blank" rel="noopener noreferrer" href="'+esc(u.href)+'"><span>'+esc(u.hostname.replace(/^www\./,''))+'<small>'+esc(u.pathname+u.search)+'</small></span>'+ic('external-link')+'</a>'}catch{return ''}}).join('');
}
function formats(e){
 let val=str(localEvent(e,true).formats?.[format]);copyValue=val;
 return '<div class="split"><div class="line">'+button('fmt:chat','Chat',format==='chat','outline')+button('fmt:website','Website',format==='website','outline')+'</div>'+(val?button('copyAction',ic('copy')+'Copy',false,'outline'):'')+'</div><pre>'+esc(val||'No saved '+format+' format for this report.')+'</pre>';
}
function reader(){
 let r=selected;
 if(!r){$('reader').innerHTML='<div class="empty">'+ic('book-open')+'Select a report to read its details.</div>';return}
 const e=focusEvent||r.last,old=e!==r.last,updated=e!==r.first,ids=r.vuln?r.ids:[],dates=(updated?'<span class="pair accent">'+ic('history')+'Updated '+stamp(e.reported_at)+'</span><span class="desktop sep">·</span><span class="first">First reported '+date(r.first.reported_at)+'</span>':'<span class="green">New</span> First reported '+stamp(e.reported_at));
 const labels=ids.length?ids.length===1?esc(ids[0]):ids.length+' CVEs':r.vuln?'Vulnerability':'Cyber news';
 const tabs=['Overview','Timeline','Sources','Formats'];
 $('reader').innerHTML='<div class="report">'+waves()+button('back',ic('chevron-left').replace('class="icon"','class="icon directional"')+'Back to '+(screen==='feed'?'alerts':'saved'),false,'mobile back')+'<div class="split"><div class="line ident">'+logo(r,true)+'<div><h3>'+esc(r.label)+'</h3><div class="pair"><span class="mono">'+labels+'</span>'+(ids.length?button('copyId',ic('copy'),false,'mini'):'')+'</div></div></div><div class="line actions">'+saveControl(r,'book')+control('share','share-2','Share report')+'</div></div><h1>'+esc(localEvent(e,true).title)+'</h1>'+originControl(e)+'<div class="line dates">'+dates+(old?button('latest','View latest update',true):'')+'</div><div class="tabs">'+tabs.map(t=>button('tab:'+t,t+(t==='Timeline'?'<span class="count">'+r.events.length+'</span>':''),t===openTab)).join('')+'</div><div class="tabbody">'+tabContent(r,e)+'</div></div>';
 reportLanguage(e);
 $('reader').scrollTop=0;
 const c=$('reader').querySelector('[data-do="copyId"]');if(c)c.setAttribute('aria-label','Copy CVE identifiers');
}

function settings(){
 
 const toggle=(key,title,on)=>'<div class="split"><b>'+title+'</b><button role="switch" class="switch" aria-label="'+title+'" aria-checked="'+on+'" data-on="'+on+'" data-do="pref:'+key+'"></button></div>';
 $('prefs').innerHTML='<h1>Settings</h1><section class="section"><h3>Appearance</h3><div class="pref">'+toggle('theme','Dark mode',options.theme==='dark')+'<div class="split language"><b>Language</b>'+button('language',arabic?'English':'العربية',false,'outline')+'</div>'+'</div></section>'+notificationCard();
 readStatus();
}
function showModal(title,body){
 const m=$('modal');m.innerHTML='<div class="split" style="margin-bottom:14px"><h2>'+title+'</h2>'+control('close','x','Close')+'</div>'+body;
 m.setAttribute('aria-label',title);m.scrollTop=0;if(!m.open)m.showModal();else m.querySelector('button')?.focus({preventScroll:true})
}
async function copy(s){try{await navigator.clipboard.writeText(s);toast('Copied to clipboard')}catch{showModal('Copy text','<textarea readonly style="width:100%;height:180px">'+esc(s)+'</textarea>');$('modal').querySelector('textarea').select()}}
function setTheme(){options.theme=options.theme==='dark'?'light':'dark';save();header();if(screen==='settings')settings()}
function handle(action){
 const [op,k]=action.split(':'),m=$('modal');
 if(['feed','saved','settings','home','search','notice','back','pick','view'].includes(op)&&location.hash)history.replaceState(null,'',location.pathname);
 if(['feed','saved','settings','home','search','notice','back','pick','view','close'].includes(op)){queuedEvent='';clearTimeout(retryHandle)}
 if(profileAction(action)||workspaceAction(action))return;
 if(m.open)m.close();
 switch(op){
 case 'language':changeLanguage();return;
 case 'original':originalId=originalId===(focusEvent||selected.last).id?'':(focusEvent||selected.last).id;reader();return;
 case 'close':return;
 case 'criteria':showCriteria(selected,focusEvent||selected.last);break;
 case 'home':case 'feed':go('feed');break;
 case 'search':go('feed',true);break;
 case 'settings':go('settings');break;
 case 'theme':setTheme();break;
 case 'inbox':inbox();break;
 case 'back':closeReport();break;
 case 'kind':changeKind(k);break;
 case 'suggest':state.query=k;state.range='all';refreshList();break;
 case 'reset':browse=state={...clear(),range:'all'};refreshList();break;
 case 'sort':showModal('Sort alerts',sorts.map((v,i)=>button('order:'+i,'<span class="grow">'+v+'<small>'+['Recent 24-hour groups, ranked by exploitation, KEV and severity','Most recent report or update first','Keep the original reporting order'][i]+'</small></span>'+(state.sort===v?ic('check'):''),state.sort===v,'option')).join(''));break;
 case 'order':state.sort=sorts[k];refreshList();break;
 case 'pick':select(all[k]);break;
 case 'more':limit+=30;list(false,true);break;
 case 'book':saveMenu(selected);break;
 case 'rowBook':saveMenu(all[k]);break;
 case 'rowShare':{const r=all[k];share(r,matchTitle(r)||r.last);break}
 case 'share':share();break;
 case 'copyLink':copy(sharing.url);break;
 case 'copyReport':copy(sharing.report);break;
 case 'nativeShare':navigator.share({title:sharing.title,url:sharing.url}).catch(e=>{if(e.name!=='AbortError')copy(sharing.url)});break;
 case 'refresh':refresh(true);break;
 case 'retryRoute':openById();break;
 case 'testDevice':case 'offDevice':case 'reloadDevice':device.manage(op);break;
 case 'confirmOff':showModal('Turn off notifications?','<p>Only this device will be unsubscribed.</p>'+button('offDevice','Turn off on this device',false,'primary'));break;
 case 'copyId':copy(selected.ids.join(', '));break;
 case 'copyAction':copy(copyValue);break;
 case 'tab':switchTab(k);break;
 case 'fmt':
  if(format!==k){
   format=k;updateTab(true);
   $('reader').querySelector('[data-do="fmt:'+format+'"]')?.focus({preventScroll:true});
  }
  break;
 case 'event':focusEvent=selected.events[Number(k)];openTab='Overview';reader();break;
 case 'latest':focusEvent=null;openTab='Overview';reader();break;
 case 'pref':if(k==='theme')setTheme();break;
 }
}
async function load(){
 $('reader').tabIndex=-1;
 brands=Object.create(null);options.rule=device.decodePrefs(null);
 document.addEventListener('error',e=>{const img=e.target;if(img?.dataset?.fallback&&img.parentElement){img.parentElement.classList.add('letter');img.replaceWith(img.dataset.fallback)}},true);
 const marks=Promise.allSettled([getJSON('./brands.json',5000),getJSON('./ui-20261215-008/marks.json',5000)]).then(([a,b])=>{
  for(const o of [...arr(a.value?.organizations),...arr(a.value?.products)])if(str(o.logo).startsWith('data:image/'))for(const name of [o.name,...arr(o.aliases)])brands[name]=o.logo;
  Object.assign(brands,b.value||{});
 });
 document.addEventListener('click',e=>{if(!all&&e.target.closest('[data-do]')?.dataset.do!=='refresh')e.stopImmediatePropagation()},true);
 document.addEventListener('click',e=>{let b=e.target.closest('button[data-do]');if(b)navigate(b.dataset.do);else if(e.target===$('modal')){const a=e.target.getBoundingClientRect();if(e.clientX<a.left||e.clientX>a.right||e.clientY<a.top||e.clientY>a.bottom)e.target.close()}});
 document.addEventListener('keydown',e=>{if(!all||$('modal').open||e.target.matches('input,textarea'))return;if(e.key==='/'){e.preventDefault();navigate('search')}if(e.key==='Escape')navigate('back')});
 window.addEventListener('hashchange',openById);
 subscribeRoutes();
 await Promise.all([marks,refresh(true)]);
 if(all&&screen==='feed'&&!$('workspace').classList.contains('reading')&&!$('query')?.value){list(false,true);reader()}
 device.load();

}
load().catch(e=>{$('entries').innerHTML='<div class="empty">Unable to load alerts. <button onclick="location.reload()">Retry</button></div>';console.error(e)});
