'use strict';
function rangeName(s){return s.range==='custom'?date(s.from)+' – '+date(s.to):ranges[s.range]}
function filterButton(s){
 const n=Object.keys(s.filters).length+Number(s.event!=='all');
 return button('filter',ic('sliders-horizontal')+'Filters'+(n?' · '+n:''),!!n,'outline');
}
const alertKinds=[['all','All'],['vulnerability','Vulnerabilities'],['news','News']];
function changeKind(key){
 const bar=$('tools');
 restrictKind(state,key);
 for(const b of bar.querySelectorAll('.seg button')){
  const active=b.dataset.do==='kind:'+key;
  b.dataset.on=active;b.setAttribute('aria-pressed',active);
 }
 // News clears vulnerability-only criteria. Reflect that without replacing the search field.
 bar.querySelector('[data-do="filter"]').outerHTML=filterButton(state);
 bar.querySelectorAll('.quick button').forEach((b,i)=>{
  const [name,value]=shortcuts[i];
  b.dataset.on=!!state.filters[name]?.includes(value);
 });
 limit=30;list(true);
}
function tools(){
 const s=state;
 readStatus();
 if(screen==='saved'){
  $('tools').innerHTML='<div class="split"><h1>Saved</h1>'+button('feed',ic('chevron-left').replace('class="icon"','class="icon directional"')+'Back to alerts',false,'outline')+'</div>';
  return;
 }
 $('tools').innerHTML='<div class="split"><h1>Alerts</h1><div class="pair toolkit">'+'<button class="withtext" data-do="saveView" aria-label="Save as view" title="Save as view">'+ic('bookmark')+'Save view</button><button class="withtext" data-do="notify" aria-label="Notify me about these results" title="Notify me about these results">'+ic('bell-ring')+'Notify</button>'+filterButton(s)+'</div></div>'+
 '<div class="field">'+ic('search')+'<input type="search" id="query" maxlength="480" aria-label="Search all alerts" placeholder="Search CVE, product or company" value="'+esc(s.query)+'"></div>'+
 '<div class="seg">'+alertKinds.map(([k,v])=>button('kind:'+k,v,s.kind===k).replace('<button ','<button aria-pressed="'+(s.kind===k)+'" ')).join('')+'</div>'+
 '<div class="quick">'+shortcuts.map(([key,val,name],i)=>button('quick:'+i,name,!!s.filters[key]?.includes(val))).join('')+'</div>'+
 '<div class="split sort"><div class="pair"><button data-do="range" id="range"></button><span id="resultCount"></span></div>'+button('sort',ic('arrow-down-wide-narrow')+s.sort+ic('chevron-down'))+'</div>';
 $('query').oninput=e=>{
  const q=e.target.value;
  if(q&&!s.query&&s.range!=='all'&&!s.pinned){s.prior=s.range;s.range='all'}
  if(!q&&s.prior){s.range=s.prior;delete s.prior}
  s.query=q;limit=30;list(true);
 };
}
function savedViews(){
 return '<div class="library"><h3>Saved views <small>'+options.views.length+'</small></h3>'+
 (options.views.map(viewRow).join('')||'<p class="small">Use the bookmark next to Alerts to save your filters, search and sort order.</p>')+
 '<h3>Bookmarks <small>'+results.length+'</small></h3></div>';
}
function rangePicker(){

 showModal('Time range','<p class="small">By latest activity, through '+stamp(now)+' Bahrain time.</p>'+['today','7','30','all','custom'].map(key=>button('period:'+key,ranges[key]+(state.range===key?ic('check'):''),state.range===key,'option')).join('')+
 '<div id="customDates" '+(state.range==='custom'?'':'hidden')+'><div class="calendars">'+['from','to'].map(k=>'<label>'+nice(k)+'<input type="date" required id="'+k+'" max="'+day(now)+'" value="'+esc(state[k]||day(k==='to'?now:now-6*86400000))+'"></label>').join('')+'</div><p class="small" id="calError" role="alert"></p>'+button('dates','Apply dates',false,'primary')+'</div>');
}
function setRange(key){
 if(key==='custom'){
  $('customDates').hidden=false;$('customDates').scrollIntoView({block:'nearest'});return;
 }
 if(key==='dates'){
  const a=$('from').value,b=$('to').value;
  if(!a||!b||a>b||b>day(now)){$('calError').textContent='Choose a start date on or before the end date, up to '+date(now)+' '+new Date(now+10800000).getUTCFullYear()+'.';return}
  key='custom';state.from=a;state.to=b;
 }
 delete state.prior;state.pinned=true;state.range=key;$('modal').close();refreshList();
}
function refreshList(){limit=30;tools();list(true)}
function saveView(){
 showModal('Save as view','<p class="small wrap">'+esc(rangeName(state))+' · '+esc(state.sort)+'<br>'+esc(describe(state))+'</p><label class="field"><input id="viewName" maxlength="58" placeholder="View name" aria-label="View name"></label><p id="viewError" role="alert" class="small"></p>'+button('commitView','Save view',false,'primary'));
 $('viewName').focus();$('viewName').onkeydown=e=>{if(e.key==='Enter')commitView()};
}
function commitView(){
 const name=$('viewName').value.trim();
 if(!name||options.views.some(v=>v.name.toLowerCase()===name.toLowerCase())){$('viewError').textContent=name?'This name is already in use.':'Enter a view name.';return}
 options.views.push({name,rule:clone(state)});if(!save()){options.views.pop();$('viewError').textContent='Browser storage unavailable';return}$('modal').close();toast('View saved');
}
function restrictKind(s,k){
 s.kind=k;
 if(k!=='all')s.includeNews=false;
 if(k==='news')for(const key of vulnKeys)delete s.filters[key];
}
function toggleValue(s,key,v){
 if(vulnKeys.includes(key)&&s.kind==='news')s.kind='vulnerability';
 const vals=s.filters[key]||[];
 s.filters[key]=vals.includes(v)?vals.filter(x=>x!==v):[...vals,v];
 if(!s.filters[key].length)delete s.filters[key];
 if(!vulnKeys.some(k=>s.filters[k]))s.includeNews=false;
}
function startEditor(push,source,origin=''){
 edit=clone(source);editingPush=push;returnTo=origin;
 if(push){edit.range='7';edit.from=edit.to='';edit.sort=sorts[0];delete edit.prior;delete edit.filters.audience_scope;delete edit.filters.audience_group}
 renderEditor();
}
function group(k,values){
 return '<div class="seg" data-group="'+k+'">'+Object.entries(values).map(([v,label])=>button('choose:'+k+':'+v,label,edit[k]===v)).join('')+'</div>';
}
function section(key){
 const [title,icon,values]=fieldMap[key],v=edit.filters[key];
 const controls=key==='audience'?'<input type="search" id="audience" aria-label="Target audience" maxlength="240" placeholder="e.g. developers, customers" value="'+esc(v)+'">':
 (key==='vendor'||key==='sector'?'<input type="search" aria-label="Find '+title+'" placeholder="Find '+title.toLowerCase()+'" data-find="'+key+'">':'')+
 '<div class="choices '+key+'">'+Object.entries(values).map(([val,label])=>'<label><input type="checkbox" data-check="'+key+'" value="'+esc(val)+'" '+(v?.includes(val)?'checked':'')+'>'+esc(label)+'</label>').join('')+'</div>';
 return '<details class="criterion" id="set-'+key+'"><summary><span class="pair">'+ic(icon)+title+'</span><small id="value-'+key+'"></small>'+ic('chevron-down')+'</summary>'+controls+button('erase:'+key,'Clear selection',false,'erase')+'</details>';
}
function renderEditor(){
 const intro=editingPush?profileIntro():'<p class="small">Select any values within a filter. All active filters must match.</p>'+button('useRule',ic('bell')+'Use my notification filters',true,'erase');
 showModal(editingPush?(profileDraft.i<0?'New profile':'Edit profile'):'Filter alerts','<div class="filterBody">'+intro+
 (editingPush?'<label class="field">'+ic('search')+'<input type="search" id="alertWords" aria-label="Notification keywords" maxlength="480" placeholder="Search keywords (optional)" value="'+esc(edit.query)+'"></label>':'')+
 (!editingPush?'<div class="filterquery">Search · '+esc(edit.query)+'</div>':'')+'<h4>Alert type</h4>'+group('kind',{all:'All',vulnerability:'Vulnerabilities',news:'News'})+
 '<h4>Report type</h4>'+group('event',{all:'Both',fresh:'New alerts',updates:'Updates'})+
 '<h4>Audience & impact</h4>'+(editingPush?['severity','audience','sector']:['severity','audience_scope','audience_group',...(edit.filters.audience?['audience']:[]),'sector']).map(section).join('')+
 '<div id="targetFilters"><h4>Vulnerability criteria</h4><p class="small">Component criteria must match the same component.</p><label id="includeNewsRow" class="withnews"><input type="checkbox" id="includeNews">Also include news matching the shared filters</label>'+vulnKeys.map(section).join('')+'</div>'+
 '<div class="editorfoot"><div id="ruleIssue" role="status" class="small amber"></div><div class="split">'+button('clearEdit','Reset filters')+'<small id="counter" aria-live="polite"></small>'+button('apply','Apply filters',false,'primary')+'</div></div></div>');
 const m=$('modal');m.scrollTop=0;
 m.querySelectorAll('[data-check]').forEach(c=>c.onchange=()=>{toggleValue(edit,c.dataset.check,c.value);updateEditor()});
 m.querySelectorAll('[data-find]').forEach(input=>input.oninput=()=>{
  for(const label of input.nextElementSibling.children)label.hidden=!label.firstChild.checked&&!words(label.textContent).includes(words(input.value));
 });
 $('includeNews').onchange=e=>{edit.includeNews=e.target.checked;updateEditor()};
 if($('audience'))$('audience').oninput=e=>{const v=e.target.value.trim();if(v)edit.filters.audience=v;else delete edit.filters.audience;updateEditor()};
 if(editingPush){
  $('profileName').oninput=e=>profileDraft.name=e.target.value;
  $('profileEnabled').onchange=e=>{profileDraft.enabled=e.target.checked;updateEditor()};
 }
 if($('alertWords'))$('alertWords').oninput=e=>{edit.query=e.target.value;updateEditor()};
 updateEditor();
}
function updateEditor(){
 const m=$('modal');
 for(const el of m.querySelectorAll('[data-group] button')){const [,k,v]=el.dataset.do.split(':');el.dataset.on=edit[k]===v;el.setAttribute('aria-pressed',el.dataset.on)}
 for(const [key,[,,labels]] of Object.entries(fieldMap)){
  const v=edit.filters[key],el=$('value-'+key);
  if(!el)continue;el.textContent=!v?'Any':key==='audience'?v:v.length>1?v.length+' selected':labels[v[0]];el.classList.toggle('accent',!!v);
 }
 $('includeNewsRow').hidden=edit.kind!=='all'||!vulnKeys.some(k=>edit.filters[k]);$('includeNews').checked=!!edit.includeNews;
 $('targetFilters').hidden=edit.kind==='news';
 const count=editingPush?matchingEvents(edit).length:findRows(edit.query,edit,false).length;
 $('counter').textContent=count.toLocaleString('en')+(editingPush?count===1?' event':' events':count===1?' alert':' alerts');
 const apply=m.querySelector('[data-do="apply"]'), issue=editingPush&&profileDraft.enabled?device.unavailable():'';
 $('ruleIssue').textContent=issue||$('ruleIssue').dataset.error||'';
 apply.disabled=!!issue;apply.textContent=editingPush?'Save profile':'Apply filters';
}
function inbox(p){
 const union=new Set((p?[p]:activeProfiles()).flatMap(x=>matchingEvents(ruleOf(x))));
 const matches=notices.filter(n=>union.has(n));
 showModal('Notification matches','<p class="small wrap">'+(p?esc(p.name):'Across all active profiles')+'</p><div class="split"><small>'+matches.length+' events · Last 7 days, not delivery receipts</small>'+button('editPush','Manage profiles',true,'outline')+'</div>'+
 (matches.map(n=>button('notice:'+notices.indexOf(n),logo(n.r)+'<span class="grow"><small>'+stamp(n.t)+' · '+(n.fresh?'New':'Updated')+'</small>'+esc(localEvent(n.e).title)+'</span>',false,'option')).join('')||'<p class="empty">No matching events.</p>'));
}
function notificationCard(){
 return '<h3>Push notifications</h3><div class="pref" id="deviceState">'+device.card()+'</div>';
}
function workspaceAction(action){
 const [op,k,v]=action.split(':'),m=$('modal');
 const close=()=>{if(m.open)m.close()};
 switch(op){
 case 'saved':go('saved');break;
 case 'saveView':saveView();break;
 case 'commitView':commitView();break;
 case 'remove':
 showModal('Remove saved view?','<p class="wrap">'+esc(options.views[k].name)+'</p>'+button('deleteView:'+k,'Remove view',false,'primary'));break;
 case 'deleteView':options.views.splice(+k,1);save();close();list();break;
 case 'view':browse=clone(options.views[k].rule);go('feed');break;
 case 'range':rangePicker();break;
 case 'period':setRange(k);break;
 case 'dates':setRange('dates');break;
 case 'quick':toggleValue(state,...shortcuts[k]);refreshList();break;
 case 'filter':startEditor(false,state);break;
 case 'notify':beginProfile(browse,'',-1,!device.unavailable());break;
 case 'editPush':close();go('settings');break;
 case 'useRule':chooseRule(false);break;
 case 'copyBrowse':startEditor(true,browse,'browse');break;
 case 'recommend':returnTo='recommended';edit=clear();edit.kind='vulnerability';edit.filters={exploitability_status:['confirmed_in_the_wild'],typical_exposure:['usually_internet_facing']};renderEditor();break;
 case 'choose':
 if(k==='kind'){restrictKind(edit,v);for(const c of m.querySelectorAll('[data-check]'))c.checked=!!edit.filters[c.dataset.check]?.includes(c.value)}
 else edit[k]=v;
 updateEditor();break;
 case 'erase':
 delete edit.filters[k];for(const c of $('set-'+k).querySelectorAll('input')){if(c.type==='checkbox')c.checked=false;else{c.value='';c.oninput?.({target:c})}}updateEditor();break;
 case 'clearEdit':returnTo='';edit.filters={};edit.includeNews=false;edit.event='all';edit.kind='all';edit.query='';renderEditor();break;
 case 'apply':if(editingPush){saveProfile()}else{close();browse=state=clone(edit);refreshList()}break;
 case 'notice':{
  close();const {r,e}=notices[k];history.replaceState(null,'',location.pathname);browse=clear();browse.sort='Last updated';go('feed');select(r,e);
  if(!mobile.matches)$('entries').querySelector('[data-on=true]')?.scrollIntoView({block:'nearest'});break}
 default:return false;
 }
 return true;
}
