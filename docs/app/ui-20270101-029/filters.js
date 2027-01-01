function ransomwareIndex(rows){
 const index=new Map(), list=x=>Array.isArray(x)?x:[], ids=x=>[...new Set(list(x).map(v=>String(v).toUpperCase()).filter(v=>/^CVE-\d{4}-\d{4,}$/.test(v)))];
 for(const r of rows)for(const e of list(r.events)){
  if(!e)continue;
  const t=Date.parse(e.reported_at);
  if(!Number.isFinite(t))continue;
  const add=(id,source)=>{if(!index.has(id))index.set(id,[]);index.get(id).push({t,source})};
  const urls=list(e.sources).map(s=>typeof s==='string'?s:s?.url).filter(s=>/^https:\/\/[a-z0-9.-]+\//i.test(s));
  const scope=ids(list(e.cves).length?e.cves:r.cves);
  for(const k of list(e.kev))if(k?.known_ransomware_campaign_use==='Known'&&scope.includes(k.cve))add(k.cve,'CISA KEV');
  for(const a of list(e.ransomware_evidence))if(a?.status==='confirmed'&&urls.includes(a.source)&&ids([a.cve]).length&&(!scope.length||scope.includes(a.cve)))add(a.cve,a.source);
  const report=urls.find(u=>!/^https:\/\/(?:[\w.-]+\.)?(?:cisa\.gov|cve\.org|nist\.gov|github\.com|githubusercontent\.com)\//i.test(u));
  if(!report)continue;
  const body=[e.title,e.summary].join('. ');
  if(!/ransomware/i.test(body))continue;
  const targets=scope.length?scope:ids(body.match(/CVE-\d{4}-\d{4,}/gi));
  if(targets.length!==1)continue;
  const id=targets[0];
  const uncertain=/\b(?:not|no|never|potential(?:ly)?|risk|rumou?rs?|possible|possibly|could|might|may|attempts?|unconfirmed|unknown|unclear|suspected|unlikely|hypothetical|simulat\w*|denied|without|unverified|retracted|reportedly|claims?|alleged\w*)\b/i;
  const direct=/\b(?:ransomware (?:operators|actors|affiliates|groups?|gangs?) (?:have |are |actively )?exploit(?:ed|ing|s)?|exploit(?:ed|ation|ing)\b[^.!?]{0,80}?(?:to (?:deploy|deliver|install|spread)|in(?: a| an)?) (?:[\w-]+ ){0,2}ransomware|(?:traced|linked|links|ties|tied) (?:[\w-]+ ){0,3}ransomware (?:deployment )?[^.!?]{0,60}\bto (?:CVE-|(?:the |a |an )?(?:vulnerable|vulnerability|flaw|exploit|[\w-]+ intrusion))|(?:confirmed|observed|documented) (?:active )?ransomware (?:exploitation|use|deployment) (?:of|via|through|using))\b/i;
  for(const sentence of body.split(/[.!?;\n]+(?:\s+|$)/)){
   if(!/ransomware/i.test(sentence)||uncertain.test(sentence))continue;
   const refs=ids(sentence.match(/CVE-\d{4}-\d{4,}/gi));
   if(refs.some(v=>v!==id)||((r.type==='news'||!scope.length)&&!refs.includes(id)))continue;
   if(direct.test(sentence)){add(id,report);break}
  }
 }
 return index;
}
function archiveSeverityBands(value){
 if(!value||/^(?:not (?:rated|disclosed|applicable|assigned|published|stated|available)|unknown|unrated|undetermined|none|n\/a)\b/i.test(value))return ['unrated'];
 const parts=value.replace(/\([^)]*\)/g,' ');
 const out=[...parts.matchAll(/(?:^|[:;|,]|\b(?:and|or|rated|for individual CVE)\b)\s*(?:up to\s+)?(?:highly\s+)?(critical|high|important|medium|moderate|low|informational|sev-1)(?![\w-])/gi)].map(m=>m[1].toLowerCase());
 return out.length?[...new Set(out)]:['other'];
}
const archiveWords=s=>s.toLowerCase().trim().split(/\s+/).filter(Boolean);

const fieldMap={
 severity:['Severity','circle-alert',{critical:'Critical',high:'High',important:'Important',medium:'Medium',moderate:'Moderate',low:'Low',informational:'Informational','sev-1':'SEV-1',unrated:'Unrated',other:'Other'}],
 audience:['Target audience','target',{}],
 sector:['Target sector','layers',{reported:'Any reported sector',unknown:'Unknown after review',unreviewed:'Not yet reviewed',not_applicable:'Not applicable'}],
 audience_scope:['Audience scope','layers',{organizations:'Organizations',individuals:'Individuals',both:'Both',unassigned:'Not yet assigned'}],
 audience_group:['Audience groups','target',{end_users:'Individuals and customers',it_administrators:'IT and system administrators',security_teams:'Security and incident response',web_hosting:'Web and hosting',network_teams:'Network teams',cloud_teams:'Cloud teams',mobile:'Mobile devices',developers:'Developers',identity_teams:'Identity and access',industrial_ot:'Industrial and OT',other:'Other',unassigned:'Not yet assigned'}],
 vendor:['Vendor','monitor',{}],
 exploitability_status:['Exploitation evidence','target',{confirmed_in_the_wild:'Confirmed exploitation',demonstrated_not_confirmed_in_the_wild:'Demonstrated only',unknown:'Unknown'}],
 typical_exposure:['Typical exposure','globe-2',{usually_internet_facing:'Public facing (usual + potential)',usually_internal:'Usually internal',unknown:'Unknown'}],
 configuration_required:['Configuration','settings-2',{default:'Default affected',non_default_required:'Non-default required',unknown:'Unknown'}],
 public_exploit_status:['Public PoC','file-text',{public_poc:'Reported',not_observed:'Not observed',unknown:'Unknown'}],
 social_trend:['Social trend','chart-no-axes-combined',{trending:'Trending',normal:'Normal discussion',low:'Low discussion',unknown:'Unknown'}],
 kev:['CISA KEV','shield-check',{listed:'Listed',absent:'Not listed',unknown:'Unknown / no CVE'}],
 days:['KEV remediation window','calendar-days',{}],
 ransomware:['Ransomware use','lock-keyhole',{known:'Confirmed use'}]
};
const componentKeys=Object.keys(fieldMap).slice(5,11),vulnKeys=Object.keys(fieldMap).slice(5);
const shortcuts=[['exploitability_status','confirmed_in_the_wild','Exploited'],['kev','listed','KEV'],['severity','critical','Critical'],['ransomware','known','Ransomware']];
const ranges={'today':'Today','7':'7 days','30':'30 days',all:'All time',custom:'Custom'};
const sorts=['Priority','Last updated','First reported'];
const clear=()=>({kind:'all',event:'all',query:'',sort:sorts[0],filters:{},range:'7',from:'',to:''});
const clone=x=>JSON.parse(JSON.stringify(x));
const day=t=>new Date(t+10800000).toISOString().slice(0,10);
let browse=clear(),state=browse,notices=[],edit,editingPush=false,returnTo='';
function scopedBands(part,event,ids,fallback){
 const id=part.cve, ratings=Array.isArray(event.cve_assessments)?event.cve_assessments:[];
 const rating=id&&ratings.find(v=>v.cve===id);
 const named=part.severity||rating?.severity;
 if(typeof named==='string'&&named.trim())return archiveSeverityBands(named);
 if(ids.length<=1)return fallback;
 if(!id)return [];
 const line=String(event.formats?.chat||'').split('\n').find(s=>/^\*?CVSS:\*?/i.test(s))||'';
 const pairs=[...line.matchAll(/\b(CVE-\d{4}-\d{4,})\s*[-–—:]\s*(?:CVSS\s*(?:v?\d\.\d)?\s*:\s*)?(\d+(?:\.\d+)?)\b/gi)];
 const hit=pairs.find(m=>m[1].toUpperCase()===id);
 const score=part.cvss_score??rating?.cvss_score??(hit?Number(hit[2]):NaN);
 if(Number.isFinite(score)&&score>=0&&score<=10)return [score>=9?'critical':score>=7?'high':score>=4?'medium':score>0?'low':'unrated'];
 return [];
}
function scopedParts(parts,ids,event,base){
 if(parts.length)return parts;
 if(ids.length<=1)return [base];
 const line=String(event.formats?.chat||'').split('\n').find(s=>/^\*?CVSS:\*?/i.test(s))||'';
 const single=line.match(/^\*?CVSS:\*?\s*(\d+(?:\.\d+)?)\s*\((CVE-\d{4}-\d{4,})\)\s*$/i);
 return ids.map(cve=>({...base,cve,severity:null,cvss_score:single&&single[2]===cve?Number(single[1]):null}));
}
function criteriaFor(r,e,history,linked){
 const latest=e===r.last, a=assess(r,e), fields=e.facts;
 const lastValue=k=>history.find(h=>h[k])?.[k];
 const target=history.find(h=>h.targetStatus);
 const sectors=arr(target?.sectors).filter(s=>str(s));
 const status=sectors.length&&['reported','confirmed'].includes(target?.targetStatus)?'reported':['unknown','not_applicable'].includes(target?.targetStatus)?target.targetStatus:'unreviewed';
 const audience=words(history.map(x=>[x.target_audience,x.relevant_audience,x.audience].map(v=>str(v)||join(v)).find(Boolean)).find(Boolean));
 const ratings=arr(e.cve_assessments).filter(c=>r.ids.includes(c.cve)).map(c=>c.severity).filter(Boolean);
 if(!ratings.length||r.ids.length>1)ratings.push(lastValue('severity')||r.severity||(latest?r.level:''));
 const severity=[...new Set(ratings.flatMap(v=>archiveSeverityBands(str(v))))];
 const kev=a.k?'listed':a.out?'absent':'unknown';
 const sources=r.ids.flatMap(id=>linked.get(id)||[]).filter(x=>latest||x.t<=Date.parse(e.reported_at));
 const ransomware=a.ransom||sources.length?'known':'unknown';
 const days=a.listed.map(k=>String(k.current_window_days??'unknown'));
 const parts=arr(fields.components).filter(c=>!c.cve||r.ids.includes(c.cve));
 const basis=latest?{...r,...fields}:fields;
 const ids=arr(e.ids).length?e.ids:r.ids;
 const scope=scopedParts(parts,ids,e,basis).filter(p=>!p.cve||r.ids.includes(p.cve)).map(p=>{
  const values={part:p,bands:scopedBands(p,e,ids,severity)};
  for(const key of componentKeys){
   if(key==='vendor'){
    let vendors=[p.vendor,...arr(p.vendor_candidates)].filter(v=>str(v)&&!/^unknown$/i.test(v));
    if(!vendors.length&&!parts.length&&r.vendor)vendors=[r.vendor];
    values.vendor=vendors.length?vendors.map(v=>v.trim().toLowerCase()):['unknown'];
    if(r.vuln)for(const v of vendors)fieldMap.vendor[2][v.trim().toLowerCase()]=v.trim();
   }else{
    let v=p[key];if(key==='exploitability_status'&&v==='confirmed_exploitation')v='confirmed_in_the_wild';
    if(key==='exploitability_status'&&(p.cve?a.listed.some(x=>x.cve===p.cve):a.confirmed))v='confirmed_in_the_wild';
    if(key==='public_exploit_status'&&v==='public_usable_confirmed')v='public_poc';
    values[key]=[Object.hasOwn(fieldMap[key][2],v)?v:'unknown'];
   }
  }
  return values;
 });
 const sector=[status];
 if(status==='reported')for(const v of sectors){const k='sector:'+v.toLowerCase();fieldMap.sector[2][k]=v;sector.push(k)}
 // Structured audience (from V7.22): audience_scope and audience_groups on the event; unassigned until the feed has them.
 const givenScope=history.find(h=>typeof h.audience_scope==='string')?.audience_scope;
 const audience_scope=givenScope==='both'?['both','organizations','individuals']:['organizations','individuals'].includes(givenScope)?[givenScope]:['unassigned'];
 const givenGroups=arr(history.find(h=>Array.isArray(h.audience_groups)&&h.audience_groups.length)?.audience_groups).filter(v=>v!=='unassigned'&&Object.hasOwn(fieldMap.audience_group[2],v));
 const audience_group=givenGroups.length?[...new Set(givenGroups)]:['unassigned'];
 return {severity,sector,audience,audience_scope,audience_group,kev:[kev],ransomware:[ransomware],days,scope,sources};
}
function prepare(){
 const linked=ransomwareIndex(all.map(r=>({type:r.kind,cves:r.ids,events:r.events.map(e=>({...e,cves:e.ids}))})));
 const unique=new Map();
 for(const r of all){
  const history=r.events.slice().reverse();
  r.meta=criteriaFor(r,r.last,history,linked);
  r.index+=' '+r.meta.audience+' '+r.meta.severity.join(' ')+' '+r.meta.scope.flatMap(c=>c.vendor).map(words).join(' ')+' ';
  if(r.vuln&&r.meta.ransomware[0]==='known'&&!r.known){r.known=true;r.priority+=3}
  for(const e of history){
   const t=Date.parse(e.reported_at);
   if(!/^evt-live-/.test(e.id)||t>now||now-t>7*86400000)continue;
   const current=unique.get(e.id);
   if(current&&current.fresh)continue;
   const meta=e===r.last?r.meta:criteriaFor(r,e,history.slice(history.indexOf(e)),linked);
   unique.set(e.id,{r,e,t,meta,fresh:e===r.first,index:' '+words([r.label,r.vendor,e.product,e.title,e.summary,e.id,...e.ids,meta.audience,join(e.sectors),...meta.severity].join(' '))+' '});
  }
 }
 notices=[...unique.values()].sort((a,b)=>b.t-a.t);
 const vendors=fieldMap.vendor[2];fieldMap.vendor[2]=Object.fromEntries(Object.entries(vendors).sort((a,b)=>a[1].localeCompare(b[1])));fieldMap.vendor[2].unknown='Unknown';
 for(const v of [...new Set(all.flatMap(r=>r.meta.days))].sort((a,b)=>a-b))fieldMap.days[2][v]=v==='unknown'?'Unknown':v==='0'?'Same day':v+(v==='1'?' day':' days');
 options.views=arr(options.views);
}
function componentMatch(p,f){
 return (!f.severity||f.severity.some(v=>p.bands.includes(v)))&&componentKeys.every(k=>!f[k]||f[k].some(v=>p[k].includes(v)));
}
function matchedParts(r,e){
 const f=state.filters;
 if(!r.vuln||e!==r.last||!r.meta||!componentKeys.some(k=>f[k]))return [];
 return r.meta.scope.filter(p=>componentMatch(p,f));
}
function matchLabel(r,e){
 const parts=matchedParts(r,e);
 if(!parts.length||(!e.facts.components.length&&r.ids.length<=1))return '';
 const labels=[...new Set(parts.map(({part:p,bands})=>[p.cve,p.product||p.component,bands.filter(b=>!state.filters.severity||state.filters.severity.includes(b)).map(nice).join(' / ')].filter(Boolean).join(' · ')))];
 return '<span class="matchedScope" dir="auto">'+(arabic?'سبب المطابقة':'Matched')+' · '+labels.map(v=>'<bdi>'+esc(v)+'</bdi>').join(' / ')+'</span>';
}
function matches(r,meta,fresh,s){
 if(s.kind!=='all'&&s.kind!==r.kind||s.event!=='all'&&fresh!==(s.event==='fresh'))return false;
 const f=s.filters;
 if(f.audience&&!words(f.audience).split(' ').every(w=>meta.audience.includes(w)))return false;
 for(const key of ['audience_scope','audience_group'])if(f[key]&&!f[key].some(v=>arr(meta[key]).includes(v)))return false;
 for(const key of (r.vuln&&componentKeys.some(k=>f[k])?['sector']:['sector','severity']))if(f[key]&&!f[key].some(v=>meta[key].includes(v)))return false;
 if(!r.vuln)return !!s.includeNews||!vulnKeys.some(k=>f[k]);
 for(const key of ['kev','days','ransomware'])if(f[key]&&!f[key].some(v=>meta[key].includes(v)))return false;
 return !componentKeys.some(k=>f[k])||meta.scope.some(p=>componentMatch(p,f));
}
function includesWords(index,q){
 return !q||q.split(' ').every(w=>index.includes(' '+w+(/^[a-z]{2,3}$/.test(q)?' ':'')));
}
function matchingEvents(s=options.rule){
 const q=words(s.query);
 return notices.filter(n=>matches(n.r,n.meta,n.fresh,s)&&includesWords(n.index,q));
}
function inRange(r,s){
 if(s.range==='all')return true;
 if(s.range==='custom')return day(r.t)>=s.from&&day(r.t)<=s.to;
 if(s.range==='today')return day(r.t)===day(now);
 return r.age<=24*Number(s.range);
}
function findRows(query=state.query,s=state,ordered=true){
 const q=words(query),rows=all.filter(r=>(screen==='saved'?options.saved.includes(r.id):inRange(r,s))&&matches(r,r.meta,!r.updated,s)&&includesWords(r.index,q));
 if(!ordered)return rows;
 return rows.sort((a,b)=>s.sort==='First reported'?Date.parse(b.first.reported_at)-Date.parse(a.first.reported_at):s.sort==='Priority'?Math.floor(a.age/24)-Math.floor(b.age/24)||b.priority-a.priority||b.t-a.t:b.t-a.t);
}
function describe(s){
 const labels=[s.kind==='all'?'':s.kind==='news'?'News':'Vulnerabilities',s.event==='all'?'':s.event==='fresh'?'New alerts':'Material updates',s.query?'“'+s.query+'”':''];
 for(const [key,v] of Object.entries(s.filters)){
  const [title,,vals]=fieldMap[key];labels.push(title+' · '+(key==='audience'?v:v.map(k=>vals[k]||k).join(' or ')));
 }
 if(s.includeNews&&s.kind==='all'&&vulnKeys.some(k=>s.filters[k]))labels.push('Also include news matching shared filters');
 return labels.filter(Boolean).join('  /  ')||'All alerts';
}
