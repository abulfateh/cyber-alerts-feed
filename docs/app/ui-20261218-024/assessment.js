'use strict';
function assess(r,e){
 const f=e===r.last?{...r,...e.facts}:{...e.facts};
 if(state.filters.typical_exposure){
  const scoped=matchedParts(r,e),exposures=new Set(scoped.map(p=>p.typical_exposure[0]));
  if(exposures.size===1){
   f.typical_exposure=scoped[0].typical_exposure[0];
   const details=new Set(scoped.map(p=>p.part.exposure_detail||p.typical_exposure[0]));
   f.exposure_detail=details.size===1?[...details][0]:'mixed';
   f.typical_exposure_evidence=details.size===1?scoped[0].part.typical_exposure_evidence:null;
  }
 }
 const scope=k=>!r.ids.length||r.ids.includes(k.cve);
 const records=arr(e.kev).filter(scope);
 const listed=(e===r.last?r.kev:records.filter(k=>k.status==='listed')).slice().sort((a,b)=>str(a.current_due_date||a.due_date||'z').localeCompare(str(b.current_due_date||b.due_date||'z')));
 const k=listed[0],windowDays=k?.current_window_days;
 const out=e===r.last&&kevMap?(!k&&r.ids.length>0&&r.ids.every(id=>/^CVE-\d{4}-\d{4,}$/.test(id))):!k&&records.some(x=>x.status==='not_listed')&&(!r.ids.length||r.ids.every(id=>records.some(x=>x.cve===id&&x.status==='not_listed')));
 const confirmed=!!k||f.exploitability_status==='confirmed_in_the_wild',demo=f.exploitability_status==='demonstrated_not_confirmed_in_the_wild';
 const poc=f.public_exploit_status==='public_poc',ransom=!!(e===r.last&&r.meta?.sources?.length)||listed.some(x=>x.known_ransomware_campaign_use==='Known');
 const unk='Unknown',external=f.typical_exposure==='usually_internet_facing',internal=f.typical_exposure==='usually_internal';
 // The public rule is shared by existing views, subscriptions and profiles.
 const exposure=external?(f.exposure_detail==='potentially_internet_facing'?'Potentially internet-facing':
  f.exposure_detail==='mixed'?'Public facing (usual + potential)':'Usually internet-facing'):internal?'Internal':unk;
 const config=f.configuration_required==='default'?'Default':f.configuration_required==='non_default_required'?'Non-default':unk;
 const trend=['low','normal','trending'].includes(f.social_trend)?nice(f.social_trend):unk;
 const days=Number.isInteger(windowDays)?windowDays+'d':'';
 const checks=[
 ['target','Exploitation',confirmed?'Confirmed':demo?'Demo only':'Unverified',f.exploitability_evidence,confirmed?'red':''],
 ['calendar-days','CISA KEV',k?'Listed'+(days?' · '+days+' allowed':''):out?'Not listed':'Unverified',null,k?'amber':''],
 ['globe-2','Typical exposure',exposure,f.typical_exposure_evidence],
 ['settings-2','Configuration',config,f.configuration_required_evidence],
 ['file-text','Public PoC',poc?'Available':f.public_exploit_status==='not_observed'?'Not observed':unk,f.public_exploit_evidence],
 ['lock-keyhole','Ransomware',ransom?'Known use':unk,null,ransom?'amber':''],
 ['chart-no-axes-combined','Social trend',trend,f.social_trend_evidence]
 ];
 return {checks,k,days,out,confirmed,demo,poc,ransom,external,internal,config,trend,f,listed,records};
}
function glance(r,e){
 if(!r.vuln)return '';
 const a=assess(r,e),parts=[];
 function add(i,text,desc=''){
  const [icon,label,value,,tone]=a.checks[i];
  parts.push('<span class="pair '+(tone||'')+'" title="'+esc(desc||label+' · '+value)+'">'+ic(icon)+esc(text)+'</span>');
 }
 if(a.confirmed||a.demo)add(0,a.confirmed?'Exploited':'Demo only');
 if(a.k)add(1,'KEV'+(a.days?' '+a.days:''),'CISA KEV'+(a.days?' · '+a.days+' allowed for remediation':''));
 if(a.external||a.internal)add(2,a.checks[2][2]);
 if(a.ransom)add(5,'Ransomware');
 if(a.poc)add(4,'Public PoC');
 if(a.config!=='Unknown')add(3,a.config+' config');
 if(a.trend==='Trending')add(6,'Trending');
 if(a.out)add(1,'KEV unlisted');
 if(!a.confirmed&&!a.demo&&parts.length<2)add(0,'Exploitation unverified');
 return '<span class="glance">'+parts.slice(0,3).join('')+'</span>';
}
function signals(r,e){
 if(!r.vuln)return '';
 const a=assess(r,e);
 const items=a.checks.slice(2).map(([icon,label,v,,tone])=>'<span class="signal"><small>'+ic(icon)+esc(label.replace('Typical exposure','Exposure').replace('Social trend','Trend'))+'</small><strong class="'+(v==='Unknown'?'dim':tone||'')+'">'+esc(v)+'</strong></span>').join('');
 return matchLabel(r,e)+'<div class="signals">'+items+button('criteria','Evidence'+ic('chevron-right').replace('class="icon"','class="icon directional"'),false,'evidence')+'</div>';
}
function citations(urls){
 return [...new Set(urls.filter(x=>str(x).startsWith('https://')))].map(x=>{
 try{const u=new URL(x);return '<a href="'+esc(u.href)+'" title="'+esc(u.href)+'" target="_blank" rel="noopener noreferrer">'+esc(u.hostname.replace(/^www\./,''))+ic('external-link')+'</a>'}catch{return ''}
 }).join('');
}
function showCriteria(r,e){
 const a=assess(r,e),keys=a.listed.length?a.listed:a.out&&kevMap&&e===r.last?r.ids.map(cve=>({cve,status:"not_listed",source:kevURL})):a.records;
 const first='<div class="assessment"><p class="caption">'+esc(r.label)+' · '+esc(stamp(e.reported_at))+' BHT</p>';
 let html=a.checks.map(([icon,label,v,proof,tone],i)=>{
  let notes=str(localProof(e,proof)),refs=[proof?.source,...arr(proof?.sources)];
  if(i===0&&a.k){notes=notes||'Recorded in the CISA Known Exploited Vulnerabilities catalog.';refs.push(...a.listed.map(x=>x.source))}
  if(i===1||i===5){
   refs=keys.map(x=>x.source);
   notes=keys.map(x=>x.cve+' · '+(i===5?(x.known_ransomware_campaign_use==='Known'?'Known use':'Unknown'):x.status==='listed'?['Listed',x.date_added&&'added '+x.date_added,x.current_window_days!=null&&x.current_window_days+' days allowed',(x.current_due_date||x.due_date)&&'due '+(x.current_due_date||x.due_date)].filter(Boolean).join(' · '):'Not listed')).join('\n');
  }
  if(i===5&&e===r.last&&r.meta?.sources?.some(x=>x.source!=='CISA KEV')){
   notes='Confirmed use in a linked report.';refs.push(...r.meta.sources.map(x=>x.source));
  }
  const checked=proof?.reviewed_at||(i===6?a.f.social_trend_checked_at:null);
  const when=checked&&Number.isFinite(Date.parse(checked))?'Checked '+stamp(checked)+' BHT':'';
  return '<section><div class="split"><span class="pair">'+ic(icon)+esc(label)+'</span><b class="'+(tone||'')+'">'+esc(v)+'</b></div><p>'+esc(notes||(v==='Unknown'||v==='Unverified'?'The report does not establish this.':'Recorded in the assessment. No separate evidence note.'))+'</p>'+(when?'<small>'+esc(when)+'</small>':'')+'<div class="cite">'+citations(refs)+'</div></section>';
 }).join('');
 const parts=arr(a.f.components).filter(c=>!c.cve||!r.ids.length||r.ids.includes(c.cve));
 if(parts.length)html+='<details><summary>Component assessments ('+parts.length+')'+ic('chevron-down')+'</summary>'+parts.map(c=>'<section><b>'+esc([c.cve,c.product].filter(Boolean).join(' · '))+'</b><p>'+esc(assess({ids:[],last:null},{facts:c}).checks.filter((x,i)=>![1,5].includes(i)&&!['Unknown','Unverified'].includes(x[2])).map(x=>x[1]+' · '+x[2]).join('\n')||'No separate rating')+'</p><div class="cite">'+citations([c.source])+'</div></section>').join('')+'</details>';
 showModal('Assessment evidence',first+html+'<section><b>Report sources</b><div class="cite">'+(citations(arr(e.sources))||'No linked sources')+'</div></section></div>');
 $('modal').scrollTop=0;
}
