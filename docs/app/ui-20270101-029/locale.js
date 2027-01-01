'use strict';
let arabic=(()=>{
 let pref;try{pref=localStorage.getItem('cyber-alerts:lang')}catch{}
 const q=new URL(location.href).searchParams.get('lang');
 if(q==='ar'||q==='en')pref=q;
 return pref==='ar'
})();
let titleCacheUpdate=0;
function setLanguagePreference(){
 const root=document.documentElement,lang=arabic?'ar':'en';
 root.lang=lang;root.dir=arabic?'rtl':'ltr';
 pushLook.put('language',lang).catch(()=>{});
 try{localStorage.setItem('cyber-alerts:lang',lang)}catch{}
 // Ignore older language requests if the user switches twice during a download.
 const generation=++titleCacheUpdate;
 if('caches' in window)caches.open('cyber-alerts-language-v1').then(async c=>{
   if(generation!==titleCacheUpdate)return;
   const key=new URL('./push-ar.json',location.href).href;
   if(!arabic){await c.delete(key);return}
   const r=await fetch(key,{cache:'no-cache',credentials:'omit'});
   if(generation===titleCacheUpdate&&r.ok&&r.headers.get('Content-Type')?.includes('json'))await c.put(key,r)
 }).catch(()=>{});
}
setLanguagePreference();
const indexedArabic=new WeakMap(),translatedEvents=new WeakSet();
function indexArabic(){
 const changed=new Set();
 if(!arabic)return changed;
 for(const r of all){
  if(indexedArabic.get(r)===arabicCatalog&&indexedArabic.has(r))continue;
  indexedArabic.set(r,arabicCatalog);
  r.baseIndex??=r.index;
  r.index=r.baseIndex+words(r.events.map(e=>{
   const v=translationFor(e);
   if(v&&!translatedEvents.has(e)){changed.add(e);translatedEvents.add(e)}
   return v?[v.title,v.summary,v.relevant_audience].join(' '):'';
  }).join(' '))+' ';
 }
 return changed;
}
// A catalog arriving in the background should not replay navigation or reset the reader.
function refreshTranslations(){
 const changed=indexArabic();
 if(!changed.size||screen==='settings')return;
 const entries=$('entries'),article=$('reader');
 if(state.query){
  const old=selected,pos=entries.scrollTop;
  list(false,true);entries.scrollTop=pos;
  if(old!==selected){reader();return}
 }else{
  for(const item of entries.querySelectorAll('.entry')){
   const e=all[Number(item.dataset.do.split(':')[1])]?.last;
   if(changed.has(e))item.querySelector('.headline').textContent=localEvent(e).title;
  }
 }
 if(!selected)return;
 const e=focusEvent||selected.last,read=article.scrollTop;
 if(changed.has(e)){
  article.querySelector('.report h1').textContent=localEvent(e,true).title;
  const note=article.querySelector('.langnote');
  if(note)note.outerHTML=originControl(e);
  reportLanguage(e);
 }
 if(openTab==='Timeline'?selected.events.some(event=>changed.has(event)):changed.has(e)&&openTab!=='Sources'){
  const expanded=[...article.querySelectorAll('details')].map(n=>n.open);
  updateTab();
  article.querySelectorAll('details').forEach((n,i)=>{if(i<expanded.length)n.open=expanded[i]});
 }
 article.scrollTop=read;
}
function changeLanguage(){
 const inBar=document.activeElement?.closest('#utilities');
 const expanded=[...$('reader').querySelectorAll('details')].map(n=>n.open);
 const read=$('reader').scrollTop,scroll=$('entries').scrollTop;
 arabic=!arabic;originalId='';setLanguagePreference();
 const u=new URL(location.href);
 u.searchParams.set('lang',arabic?'ar':'en');
 history.replaceState(history.state,'',u);
 localizePage(arabic,()=>{
  header();renderMonitoring();
  if(screen!=='settings')tools();
  indexArabic();
  if(screen==='feed'&&!state.query){
   // The feed has the same order and selection in both languages.
   updateRangeLabel();
   for(const item of $('entries').querySelectorAll('.entry')){
    const e=all[Number(item.dataset.do.split(':')[1])].last;
    item.querySelector('time').textContent=rowTime(e);
    item.querySelector('.headline').textContent=localEvent(e).title;
   }
   reader();
  }else redraw();
 });
 if(screen!=='settings'){
  $('reader').querySelectorAll('details').forEach((n,i)=>{if(i<expanded.length)n.open=expanded[i]});
  $('reader').scrollTop=read;$('entries').scrollTop=scroll;
 }
 const control=document.querySelector((inBar?'#utilities':'#prefs')+' [data-do="language"]');
 control?.focus({preventScroll:true});
 if(arabic&&!archiveReady)loadArabic().then(()=>{
  if(!arabic)return;
  refreshTranslations();
  startArchive();
 });
}
let arabicCatalog,archiveLoading,originalId='';
async function loadArabic(){
 if(!arabic||arabicCatalog)return;
 if(!archiveLoading)archiveLoading=getJSON('./recent.ar.json',5000).then(v=>{if(v?.language==='ar'&&v.events)arabicCatalog=v.events}).catch(()=>{}).finally(()=>archiveLoading=null);
 return archiveLoading
}
const localized=new WeakMap();
function translationFor(e){
 if(!arabic||!e)return;
 if(e.translations?.ar?.title)return e.translations.ar;
 const v=arabicCatalog?.[e.id];if(!v)return;
 if(localized.has(e))return localized.get(e);
 const fields=[e.reported_at,e.title,e.type,e.summary,e.recommended_action,e.relevant_audience,e.formats?.chat,e.formats?.website,
 ...['configuration_required','exploitability','public_exploit','social_trend','typical_exposure'].map(k=>e.assessment?.[k+'_evidence']?.notes)];
 let h=2166136261;
 for(const b of new TextEncoder().encode(fields.join('\0')+'\0'))h=Math.imul(h^b,16777619)>>>0;
 const a=h.toString(16)===v.source?v:null;localized.set(e,a);return a
}
function localEvent(e,report=false){
 const v=report&&originalId===e.id?null:translationFor(e);
 if(!v)return e;
 return {...e,...Object.fromEntries(['title','type','summary','recommended_action','relevant_audience'].filter(k=>typeof v[k]==='string'&&v[k]).map(k=>[k,v[k]])),formats:{...e.formats,...v.formats}}
}
function localProof(e,proof){
 const notes=typeof proof==='string'?proof:proof?.notes;
 if(!notes||originalId===e.id)return notes;
 const key=Object.keys(e.assessment||{}).find(k=>k.endsWith('_evidence')&&
  (e.assessment[k]===proof||e.assessment[k]?.notes===notes));
 return translationFor(e)?.evidence?.[key]||notes
}

function originControl(e){
 if(!arabic)return '';
 const v=translationFor(e),orig=originalId===e.id;
 return '<div class="langnote">'+(v?(orig?'النص الإنجليزي الأصلي':v.mixed?'ترجمة آلية جزئية':'ترجمة آلية')+button('original',orig?'عرض الترجمة':'عرض الأصل',false,'erase'):'النص الأصلي بالإنجليزية · الترجمة غير متاحة')+'</div>'
}
const uiArabic=Object.fromEntries(`Alerts|التنبيهات
Saved|المحفوظات
Settings|الإعدادات
Search|بحث
Search alerts|البحث في التنبيهات
Search all alerts|البحث في كل التنبيهات
Search CVE, product or company|ابحث برقم CVE أو المنتج أو الشركة
Switch theme|تغيير المظهر
Loading alerts…|جارٍ تحميل التنبيهات…
Notification matches|التنبيهات المطابقة
Save view|حفظ البحث
Save as view|حفظ كبحث
Notify|إشعارات
Notify me about these results|أشعرني بهذه النتائج
Filters|الفلاتر
All|الكل
Vulnerabilities|الثغرات
News|الأخبار
Vulnerability|ثغرة
Cyber news|أخبار سيبرانية
Exploited|مستغلّة
Critical|حرجة
High|عالية
Medium|متوسطة
Low|منخفضة
Moderate|متوسطة
Important|مهمّة
Informational|للعلم
Unrated|غير مصنّفة
Ransomware|برمجيات الفدية
Today|اليوم
7 days|7 أيام
30 days|30 يومًا
All time|كل الفترات
Custom|فترة مخصّصة
Priority|الأولوية
Last updated|آخر تحديث
First reported|أول ظهور
Updated|تحديث
New|جديد
New alerts|تنبيهات جديدة
Material updates|تحديثات جوهرية
Back to alerts|العودة للتنبيهات
Back to saved|العودة للمحفوظات
Overview|نظرة عامة
Timeline|التسلسل الزمني
Sources|المصادر
Formats|الصيغ
Chat|المحادثة
Website|الموقع
Copy|نسخ
No saved chat format for this report.|لا توجد صيغة محادثة محفوظة لهذا التقرير.
No saved website format for this report.|لا توجد صيغة موقع محفوظة لهذا التقرير.
First report|التقرير الأول
View latest update|عرض آخر تحديث
Copy CVE identifiers|نسخ معرّفات الثغرات
CVSS score|درجة CVSS
Top CVSS|أعلى CVSS
Severity|الخطورة
Exploitation|الاستغلال
Confirmed|مؤكد
Unverified|غير مؤكد
Demo only|إثبات فقط
Listed|مدرجة
Not listed|غير مدرجة
Due today|المهلة تنتهي اليوم
Exposure|التعرّض
Typical exposure|نطاق التعرّض
Public facing (usual + potential)|التعرّض للإنترنت (معتاد أو محتمل)
Potentially internet-facing|قد يتعرّض للإنترنت
Internet-facing|متاح للإنترنت
Internal|داخلي
Configuration|الإعدادات
Default|افتراضية
Non-default|غير افتراضية
Default config|إعدادات افتراضية
Non-default config|إعدادات خاصة
Public PoC|إثبات علني (PoC)
Available|متاح
Not observed|لم يُرصد
Known use|استخدام مؤكد
Known|مؤكد
Unknown|غير معروف
Social trend|التداول الاجتماعي
Trend|التداول
Normal|عادي
Trending|رائج
Evidence|الأدلة
KEV unlisted|غير مدرجة في KEV
Exploitation unverified|الاستغلال غير مؤكد
Recorded in the CISA Known Exploited Vulnerabilities catalog.|مدرجة في كتالوج الثغرات المستغلة (CISA KEV).
Confirmed use in a linked report.|تأكد الاستخدام في تقرير مرتبط.
The report does not establish this.|لم يثبت التقرير ذلك.
Recorded in the assessment. No separate evidence note.|مُسجّل في التقييم دون ملاحظة مستقلة.
Summary|الملخص
Recommended action|الإجراء الموصى به
Copy action|نسخ الإجراء
Affected technology|التقنية المتأثرة
Audience|الفئة المعنية
Target sectors|القطاعات المستهدفة
Organizations|المؤسسات
Affected systems & context|الأنظمة المتأثرة والسياق
CISA remediation window|مهلة المعالجة لدى CISA
Ransomware use|الاستخدام في هجمات الفدية
Added|تاريخ الإدراج
Due date|الموعد النهائي
Deadlines apply to US federal civilian agencies.|تنطبق المهل على الوكالات المدنية الفيدرالية الأمريكية.
No linked sources for this report.|لا توجد مصادر مرتبطة بهذا التقرير.
Select a report to read its details.|اختر تقريرًا لقراءة تفاصيله.
Save alert|حفظ التنبيه
Remove bookmark|إزالة من المحفوظات
Share report|مشاركة التقرير
Share alert|مشاركة التنبيه
Share via…|مشاركة عبر…
Copy link|نسخ الرابط
Copy report text|نسخ نص التقرير
Copied to clipboard|تم النسخ
Copy text|نسخ النص
Close|إغلاق
Alert saved|تم حفظ التنبيه
Bookmark removed|تمت الإزالة من المحفوظات
Load more alerts|تحميل المزيد
No bookmarks yet|لا توجد تنبيهات محفوظة
No matches|لا توجد نتائج مطابقة
Show all alerts|عرض كل التنبيهات
Browse alerts|تصفّح التنبيهات
Saved views|عمليات البحث المحفوظة
Bookmarks|التنبيهات المحفوظة
Use the bookmark next to Alerts to save your filters, search and sort order.|اضغط على إشارة الحفظ بجوار التنبيهات لحفظ الفلاتر والبحث والترتيب.
Time range|الفترة الزمنية
Apply dates|تطبيق التواريخ
Sort alerts|ترتيب التنبيهات
Recent 24-hour groups, ranked by exploitation, KEV and severity|فترات متتالية من 24 ساعة، بالأولوية حسب الاستغلال وKEV والخطورة
Most recent report or update first|أحدث تقرير أو تحديث أولًا
Keep the original reporting order|حسب تاريخ أول ظهور
View saved|تم حفظ البحث
This name is already in use.|الاسم مستخدم بالفعل.
Enter a view name.|أدخل اسمًا للبحث.
Clear selection|إلغاء التحديد
Select any values within a filter. All active filters must match.|اختر قيمة أو أكثر داخل كل فلتر. يجب أن تتحقق جميع الفلاتر النشطة.
Use my notification filters|استخدام فلاتر إشعاراتي
Filter alerts|تصفية التنبيهات
Alert type|نوع التنبيه
Report type|نوع التقرير
Both|كلاهما
Updates|التحديثات
Audience & impact|الفئات والأثر
Target audience|الفئة المستهدفة
Audience scope|نطاق الجمهور
Audience groups|فئات الجمهور
Individuals|الأفراد
Not yet assigned|لم يُحدَّد بعد
Individuals and customers|الأفراد والعملاء
IT and system administrators|مسؤولو تقنية المعلومات والأنظمة
Security and incident response|فرق الأمن والاستجابة للحوادث
Web and hosting|المواقع والاستضافة
Network teams|فرق الشبكات
Cloud teams|فرق السحابة
Mobile devices|الأجهزة المحمولة
Developers|المطورون
Identity and access|الهوية والدخول
Industrial and OT|الأنظمة الصناعية والتشغيلية
Target sector|القطاع المستهدف
Any reported sector|أي قطاع مذكور
Unknown after review|غير معروف بعد المراجعة
Not yet reviewed|لم يُراجع بعد
Not applicable|لا ينطبق
Vendor|المورّد
Find vendor|ابحث عن مورّد
Find target sector|ابحث عن قطاع
e.g. developers, customers|مثل developers أو customers
Exploitation evidence|أدلة الاستغلال
Confirmed exploitation|استغلال مؤكد
Demonstrated only|إثبات فقط
Usually internet-facing|متاح عادةً للإنترنت
Usually internal|داخلي عادةً
Default affected|الإعدادات الافتراضية متأثرة
Non-default required|يتطلب إعدادات غير افتراضية
Reported|ورد في تقارير
Normal discussion|تداول عادي
Low discussion|تداول محدود
Unknown / no CVE|غير معروف أو دون CVE
KEV remediation window|مهلة المعالجة في KEV
Confirmed use|استخدام مؤكد
Same day|اليوم نفسه
Vulnerability criteria|معايير الثغرات
Component criteria must match the same component.|يجب أن تنطبق المعايير على المكوّن نفسه.
Also include news matching the shared filters|ضمّ الأخبار المطابقة للفلاتر المشتركة
Reset filters|مسح الفلاتر
Apply filters|تطبيق الفلاتر
Any|الكل
Other|أخرى
Appearance|المظهر
Dark mode|الوضع الداكن
Language|اللغة
Install app|تثبيت التطبيق
On iPhone, use Share → Add to Home Screen.|على آيفون، اختر مشاركة ثم إضافة إلى الشاشة الرئيسية.
App update available|يتوفر تحديث للتطبيق
Update now|تحديث الآن
Update|تحديث
Refresh|تحديث
Retry|إعادة المحاولة
Logo credits|مصادر الشعارات
Design credits|حقوق التصميم
Public JSON|ملف JSON العام
Refresh failed · Retry|تعذّر التحديث · إعادة المحاولة
Refresh failed. Showing the last successful load.|تعذّر التحديث. تظهر آخر نسخة متاحة.
Unable to load the feed.|تعذّر تحميل التنبيهات.
Unable to refresh alerts|تعذّر تحديث التنبيهات
Waiting for this alert to sync…|بانتظار مزامنة التنبيه…
Alert unavailable|التنبيه غير متاح
This event could not be found in the current feed.|تعذّر العثور على الحدث في القائمة الحالية.
Retry this alert|إعادة المحاولة
Browser storage unavailable|التخزين في المتصفح غير متاح
New profile|ملف جديد
Profile name|اسم الملف
View name|اسم البحث
Group name|اسم المجموعة
Edit profile|تعديل الملف
Save profile|حفظ الملف
Profile saved|تم حفظ الملف
Profile actions|خيارات الملف
Group actions|خيارات المجموعة
More actions|خيارات إضافية
Delete profile|حذف الملف
Delete group|حذف المجموعة
Delete profile?|حذف الملف؟
Delete group?|حذف المجموعة؟
Share|مشاركة
Share group|مشاركة المجموعة
Share profile|مشاركة الملف
Share view|مشاركة البحث
Shared group|مجموعة مشتركة
Shared profile|ملف مشترك
Shared view|بحث مشترك
Across all active profiles|جميع الملفات النشطة
Manage profiles|إدارة الملفات
No matching events.|لا توجد أحداث مطابقة.
Push notifications|الإشعارات الفورية
Remove saved view?|حذف البحث المحفوظ؟
Remove view|حذف البحث
Rename view|تغيير اسم البحث
Remove saved view|حذف البحث المحفوظ
Paused|متوقف مؤقتًا
On|مفعّل
Group paused|المجموعة متوقفة
Reload device settings|إعادة تحميل إعدادات الجهاز
Import link|استيراد رابط
Matches|المطابقات
Profiles|ملفات الإشعارات
Use saved view|استخدام بحث محفوظ
Groups|المجموعات
New group|مجموعة جديدة
Send test|إرسال اختبار
Unsubscribe|إلغاء الاشتراك
Use current alert filters|استخدام فلاتر التنبيهات الحالية
Recommended|موصى به
Changes saved|حُفظت التغييرات
Edit group|تعديل المجموعة
Save group|حفظ المجموعة
Group saved|تم حفظ المجموعة
Create profile|إنشاء ملف
Use a saved view|استخدام بحث محفوظ
Use a profile|استخدام ملف
Checking this device…|جارٍ فحص الجهاز…
Import paused|استيراد دون تفعيل
Save a separate copy on this device. You can create a notification profile from Saved.|احفظ نسخة مستقلة على هذا الجهاز. يمكنك إنشاء ملف إشعارات من المحفوظات.
This group starts paused. Turning it on will activate all its copied profiles.|تُستورد المجموعة متوقفة. تشغيلها يفعّل كل الملفات المنسوخة فيها.
This profile starts paused. Enable it in Settings.|يُستورد الملف متوقفًا. يمكنك تفعيله من الإعدادات.
Cannot open link|تعذّر فتح الرابط
Try another link|جرّب رابطًا آخر
Imported paused|تم الاستيراد دون تفعيل
Show in Alerts|عرض في التنبيهات
Duplicate profile|نسخ الملف
Preview matches|معاينة المطابقات
Profiles will remain. Profiles losing their only paused group will stay paused.|ستبقى الملفات محفوظة، وتظل الملفات التي تفقد مجموعتها المتوقفة الوحيدة متوقفة.
This removes the profile from all groups. Empty groups will be removed.|سيُحذف الملف من كل المجموعات وتُحذف المجموعات الفارغة.
Save name|حفظ الاسم
Choose a unique name.|اختر اسمًا غير مستخدم.
Review the filters before saving.|راجع الفلاتر قبل الحفظ.
Preview|معاينة
Create a profile from scratch or tap Notify in Alerts to use the current search.|أنشئ ملفًا أو اضغط على إشعارات في صفحة التنبيهات لاستخدام البحث الحالي.
Bundle profiles to share them or pause them together.|اجمع الملفات لمشاركتها أو إيقافها معًا.
Any active profile can trigger a push. An event matching several profiles is sent once per device. A grouped profile needs at least one of its groups on.|يصلك إشعار واحد لكل حدث على الجهاز حتى لو طابق عدّة ملفات نشطة. ويحتاج الملف ضمن مجموعة إلى تشغيل مجموعة واحدة على الأقل من مجموعاته.
Enable on this device|تفعيل على هذا الجهاز
Enable group|تفعيل المجموعة
Select profiles to include. Paused profiles stay paused.|اختر الملفات. تظل الملفات المتوقفة على حالها.
Counts cover 7 days. Push applies to future events, without the view’s dates or sort order. Values within each filter match any selection. All filters must match.|العدد لآخر 7 أيام. تسري الإشعارات على الأحداث المقبلة بصرف النظر عن التواريخ والترتيب. يجب أن يطابق الحدث قيمة واحدة على الأقل داخل كل فلتر نشط.
Anyone with the link can read these names, keywords and filters. The link is a snapshot. Device details and notification settings stay private.|من يملك الرابط يمكنه قراءة الأسماء والكلمات والفلاتر وقت المشاركة فقط. تبقى بيانات الجهاز وإعدادات الإشعارات خاصة.
Notification keywords|كلمات الإشعارات
Search keywords (optional)|كلمات البحث (اختياري)
Saving changes…|جارٍ الحفظ…
Push service unavailable.|خدمة الإشعارات غير متاحة.
New enrollment is closed.|التسجيل الجديد مغلق.
Not subscribed|غير مشترك
Open from your Home Screen|افتح التطبيق من الشاشة الرئيسية
How to install|طريقة التثبيت
Check again|إعادة الفحص
How to unblock|طريقة رفع الحظر
Allow notifications in your device or browser settings, then check again.|اسمح بالإشعارات من إعدادات الجهاز أو المتصفح، ثم أعد الفحص.
Permission needed|بانتظار إذن الإشعارات
Enable notifications|تفعيل الإشعارات
Your existing profiles will be kept.|ستبقى ملفات الإشعارات الحالية محفوظة.
Allow notifications, then choose which alerts to receive.|اسمح بالإشعارات، ثم اختر التنبيهات التي تودّ تلقّيها.
Permission allowed|تم السماح بالإشعارات
Create or enable a profile to start receiving alerts.|أنشئ ملف إشعارات أو فعّل ملفًا موجودًا لبدء تلقّي التنبيهات.
Device disconnected|انقطع اتصال الجهاز بخدمة الإشعارات
Reconnect|إعادة الاتصال
In Safari, tap Share, then Add to Home Screen.|في سفاري، اضغط على «مشاركة»، ثم «إضافة إلى الشاشة الرئيسية».
Open Cyber Alerts from its icon, then tap Settings and Enable notifications.|افتح تطبيق Cyber Alerts من أيقونته، ثم اختر «الإعدادات» واضغط على «تفعيل الإشعارات».
Open Settings on your device, then Notifications.|افتح «الإعدادات» على جهازك، ثم اختر «الإشعارات».
Choose Cyber Alerts and turn on Allow Notifications.|اختر Cyber Alerts وفعّل «السماح بالإشعارات».
In Chrome, open abulfateh.github.io and tap Site controls, then Permissions.|في كروم، افتح موقع abulfateh.github.io واضغط على «عناصر التحكّم بالموقع»، ثم «الأذونات».
Set Notifications to Allow. Also check notifications for Chrome or Cyber Alerts in Android settings.|اختر «السماح» للإشعارات. تأكد أيضًا من تفعيل إشعارات كروم أو Cyber Alerts في إعدادات أندرويد.
Open site settings next to the address bar for abulfateh.github.io.|افتح إعدادات موقع abulfateh.github.io بجانب شريط العنوان.
Set Notifications to Allow. Check that your system allows notifications for this browser.|اختر «السماح» للإشعارات وتأكد من أن النظام يسمح بإشعارات هذا المتصفح.
Permission not granted. Tap Enable notifications to try again.|لم يُمنح الإذن. اضغط على «تفعيل الإشعارات» للمحاولة مجددًا.
Reconnect in Settings before saving changes.|أعد الاتصال من الإعدادات قبل حفظ التغييرات.
Could not verify the subscription. Check again.|تعذّر التحقق من الاشتراك. أعد الفحص.
Check notification settings before saving.|تحقّق من إعدادات الإشعارات قبل الحفظ.
Push is unavailable in this browser.|هذا المتصفح لا يدعم الإشعارات الفورية.
Refresh device settings before reconnecting.|حدّث إعدادات الجهاز قبل إعادة الاتصال.
Settings changed. Check again before reconnecting.|تغيّرت الإعدادات. أعد الفحص قبل إعادة الاتصال.
The browser could not register notifications. Check device permissions and try again.|تعذّر تسجيل الإشعارات في المتصفّح. تحقّق من أذونات الجهاز وحاول مجددًا.
Registration expired. Check again to refresh this device.|انتهى تسجيل الجهاز. أعد الفحص لتحديث بياناته.
Device registration changed or is already in use. Check again.|تغيّر تسجيل الجهاز أو أنه مستخدم بالفعل. أعد الفحص.
The service could not reconnect this device. Try again.|تعذّر على الخدمة إعادة ربط الجهاز. حاول مجددًا.
Could not confirm the connection. Check again.|تعذّر تأكيد الاتصال. أعد الفحص.
Notifications blocked|الإشعارات محظورة
Delivery paused by service|الإرسال متوقف مؤقتًا من الخدمة
Subscribed on this device|الاشتراك مفعّل على هذا الجهاز
Original rule|القاعدة الأصلية
Notification|إشعار
Push is unavailable here. On iPhone, open the installed app.|الإشعارات غير متاحة هنا. على آيفون، افتح التطبيق المثبّت.
Enable notifications in your browser settings.|فعّل الإشعارات من إعدادات المتصفح.
Test requested|طُلب إرسال اختبار
Profiles saved locally. Notifications off.|حُفظت الملفات على الجهاز. الإشعارات متوقفة.
Turn off notifications?|إيقاف الإشعارات؟
Only this device will be unsubscribed.|سيُلغى الاشتراك على هذا الجهاز فقط.
Turn off on this device|إيقاف على هذا الجهاز
Assessment evidence|أدلة التقييم
Report sources|مصادر التقرير
No linked sources|لا توجد مصادر مرتبطة
No separate rating|لا يوجد تقييم مستقل
App mode|وضع التطبيق
Installed|مثبّت
Installing…|جارٍ التثبيت…
In Chrome, open ⋮ → Add to home screen → Install.|في Chrome، افتح ⋮ ثم إضافة إلى الشاشة الرئيسية ثم تثبيت.
Installation skipped.|تم تخطّي التثبيت.
Use the Chrome menu to install.|استخدم قائمة Chrome للتثبيت.
48-hour review|مراجعة 48 ساعة
Monitoring|حالة الرصد
All alerts|كل التنبيهات
Also include news matching shared filters|تضمين الأخبار المطابقة للفلاتر المشتركة
Unable to load alerts.|تعذّر تحميل التنبيهات.
Use Save view in Alerts.|اختر حفظ البحث من التنبيهات.
Use a unique name and select at least one profile.|اختر اسمًا غير مستخدم وحدّد ملفًا واحدًا على الأقل.
Enter a unique profile name.|أدخل اسمًا غير مستخدم للملف.
Use letters or numbers in search keywords.|استخدم حروفًا أو أرقامًا في البحث.
Invalid shared filters.|الفلاتر المشتركة غير صالحة.
Storage unavailable.|التخزين غير متاح.
Unable to share|تعذّرت المشاركة
Profiles changed. Reopen the editor.|تغيّرت الملفات. أعد فتح المحرّر.
Check the names and filters or share fewer profiles at once.|تحقّق من الأسماء والفلاتر أو شارك ملفات أقل.
Long link. If your messenger cuts it off, copy the entire link into Import link.|إذا اقتُطع الرابط الطويل، انسخه كاملًا في استيراد رابط.
Check the link is complete and from this app. Use a current browser for compressed links.|تأكد من اكتمال الرابط وأنه من هذا التطبيق. استخدم متصفحًا حديثًا للروابط المضغوطة.
Push setup pending. Retry in Settings.|إعداد الإشعارات معلّق. أعد المحاولة من الإعدادات.
Push service version unavailable.|إصدار خدمة الإشعارات غير متاح.
Could not contact push service.|تعذّر الاتصال بخدمة الإشعارات.
Refresh to load the latest push service.|حدّث الصفحة لتحميل أحدث إصدار لخدمة الإشعارات.
This device supports up to 64 profiles and 32 groups.|يدعم هذا الجهاز 64 ملفًا و32 مجموعة كحد أقصى.
Reload device settings before importing or saving.|أعد تحميل إعدادات الجهاز قبل الاستيراد أو الحفظ.
These profiles are too large. Reduce the number of selections.|حجم الملفات كبير. قلّل عدد الخيارات.
Device subscription missing. Reopen the installed app to reconnect.|تعذّر العثور على اشتراك الجهاز. أعد فتح التطبيق المثبّت للاتصال.
Save could not be verified. Reload before editing.|تعذّر التحقق من الحفظ. أعد التحميل قبل التعديل.
Monitoring details|تفاصيل الرصد
Checking…|جارٍ التحقق…
24h history|سجل 24 ساعة
Daily review|المراجعة اليومية
Complete|مكتمل
Partial|جزئي
Failed|فشل
Not due|لم يحن الموعد
In progress|قيد التنفيذ
National advisories|التحذيرات الوطنية
Vendor advisories|تحذيرات المورّدين
Threat intelligence|معلومات التهديدات
Security news|أخبار الأمن السيبراني
Ransomware & breaches|الفدية والاختراقات
Consumer security|أمن المستهلك
Social trends|التداول الاجتماعي
Refresh failed|فشل التحديث
Unavailable|غير متاح
Awaiting first report|بانتظار أول تقرير
Time unknown|الوقت غير معروف
Stale|بيانات قديمة
Refresh the feed to retry.|حدّث التنبيهات لإعادة المحاولة.
No monitoring report has been published yet.|لم يُنشر تقرير رصد بعد.
Coverage unknown|التغطية غير معروفة
Refresh failed. Showing the last loaded report.|تعذّر التحديث. يظهر آخر تقرير متاح.
Report over two hours old. Refresh to check for updates.|مضت أكثر من ساعتين على التقرير. حدّث للتحقق من المستجدات.
Source coverage|تغطية المصادر
Check totals unavailable|إجماليات الفحوص غير متاحة
Data synchronization|مزامنة البيانات
No events due|لا توجد أحداث مستحقة
No sync data reported|لا توجد بيانات مزامنة
Data completeness|اكتمال البيانات
No live events in 24h|لا أحداث مباشرة خلال 24 ساعة
No completeness data reported|لا توجد بيانات عن الاكتمال
Inconsistent|غير متسق
Latest run|آخر دورة
Pending across runs|المعلّق عبر الدورات
Newly archived|أُرشف حديثًا
Recovered from backlog|استُعيد من المعلّق
Delayed alerts|التنبيهات المتأخرة
New threats · saved / detected|التهديدات الجديدة · المحفوظ / المرصود
KEV additions · saved / detected|إضافات KEV · المحفوظ / المرصود
Outstanding|قيد الانتظار
Over 24 hours|أكثر من 24 ساعة
Oldest at last check|الأقدم عند آخر فحص
Pending since|معلّق منذ
Identity|الهوية
Sync|المزامنة
Last complete check|آخر فحص مكتمل
The latest report contains source totals only. Group details will appear when reported.|يتضمن التقرير إجماليات المصادر فقط. ستظهر تفاصيل المجموعات عند توفرها.
Official & research|المصادر الرسمية والبحثية
Discovery & trends|الاكتشاف والاتجاهات
No checks due|لا فحوص مستحقة
Social trends are due every three hours. The other groups are checked hourly.|يُفحص التداول الاجتماعي كل ثلاث ساعات وبقية المجموعات كل ساعة.
No daily review has been reported yet.|لم ترد مراجعة يومية بعد.
Reconciliation|المطابقة
Status|الحالة
From|من
To|إلى
Through|حتى
Last completed|آخر اكتمال
Missed events found|أحداث فائتة اكتُشفت
Missed events saved|أحداث فائتة حُفظت
KEV entries still missing|إدخالات KEV المفقودة
Formats repaired|الصيغ المصححة
The review starts on the first available run at or after 03:00 Bahrain time.|تبدأ المراجعة في أول دورة متاحة من الساعة 03:00 بتوقيت البحرين.
No valid report time available.|وقت التقرير غير متاح.
Inspect a monitoring run in Bahrain time|عرض دورة رصد بتوقيت البحرين
Hourly source coverage|تغطية المصادر لكل ساعة
Source coverage · 24h|تغطية المصادر · 24 ساعة
Selected check|الفحص المحدد
Event activity|نشاط الأحداث
Checked / planned|المفحوص / المخطط
Synchronization|المزامنة
Completeness|الاكتمال
Consecutive failures|إخفاقات متتالية
Archived / from backlog|المؤرشف / من المعلّق
KEV · saved / detected|KEV · المحفوظ / المرصود
Pending / over 24h|المعلّق / أكثر من 24 ساعة
Bahrain time (UTC+3). Recovered events were detected earlier. KEV additions may overlap with threats.|بتوقيت البحرين (UTC+3). رُصدت الأحداث المستعادة سابقًا. قد تتداخل إضافات KEV مع التهديدات.`.split('\n').map(line=>line.split('|')));
// Cache recurring labels, not a growing history of reports.
const labelCache=new Map();
function arLabel(s){
 if(labelCache.has(s))return labelCache.get(s);
 const translated=translateLabel(s);
 if(labelCache.size>=512)labelCache.clear();
 if(s.length<120)labelCache.set(s,translated);
 return translated;
}
function translateLabel(s){
 const v=s.trim();if(!v||!/[a-zA-Z]/.test(v))return s;
 const one=t=>Object.hasOwn(uiArabic,t)?uiArabic[t]:t;
 let a=one(v);
 if(a===v)a=v.split('  /  ').map(x=>x.split(' · ').map(z=>z.split(' or ').map(one).join(' أو ')).join(' · ')).join('  /  ')
 .replace('Report over two hours old. Refresh to check for updates.',uiArabic['Report over two hours old. Refresh to check for updates.'])
 .replace('Refresh failed. Showing the last loaded report.',uiArabic['Refresh failed. Showing the last loaded report.'])
 .replace(' pending for more than 24 hours at the last check.',' معلّق لأكثر من 24 ساعة عند آخر فحص.')
 .replace(' checked ·',' فحص مكتمل ·').replace('Failure streak ','فحوص متتالية غير مكتملة ').replace('No checks due','لا فحوص مستحقة')
 .replace(' observations. Select a bar to inspect a check. Gaps indicate missing readings.',' قراءة. اختر عمودًا لفحص دورة. تمثل الفجوات قراءات مفقودة.')
 .replace(/^(\d+) overdue$/,'$1 متأخر')
 .replace(/^Feed synced · (.*) Bahrain$/,'تمت المزامنة · $1 بتوقيت البحرين')
 .replace(/^Last sync /,'آخر مزامنة ').replace(' Bahrain · ',' بتوقيت البحرين · ').replace('KEV from feed only','بيانات KEV من التنبيهات فقط')
 .replace(/^Updated /,'آخر تحديث ').replace(/^First reported /,'أول ظهور ').replace(/^Checked /,'تاريخ التحقق ').replace(' BHT',' بتوقيت البحرين')
 .replace(/^Last check /,'آخر فحص ').replace(' AST',' بتوقيت البحرين')
 .replace(/(\d+) of (\d+) checks/g,'$1 من $2 فحص').replace(/(\d+) of (\d+) due events in the feed/,'$1 من $2 من الأحداث المستحقة').replace(/(\d+) of (\d+) fully documented · 24h/,'$1 من $2 مكتملة خلال 24 ساعة')
 .replace(' unavailable',' غير متاح').replace(' unchecked',' لم يُفحص')
 .replace('Consecutive incomplete checks:','فحوص متتالية غير مكتملة:').replace('Last reported coverage:','آخر تغطية مسجلة:').replace('Partial.','جزئية.').replace('Complete.','مكتملة.')
 .replace('Formats in the last 24h · Chat','الصيغ خلال 24 ساعة · المحادثة').replace('Public Website','الموقع العام')
 .replace('By latest activity, through','حسب آخر نشاط حتى').replace('Bahrain time','بتوقيت البحرين')
 .replace('Vulnerabilities (','الثغرات (').replace('Component assessments (','تقييمات المكوّنات (')
 .replace(/(\d+)(?: days?|d) overdue/,'متأخر $1 يوم').replace(/(\d+)(?: days?|d) left/,'متبقّي $1 يوم')
 .replace(/(\d+)d allowed( for remediation)?/,'المهلة $1 يوم').replace(/(\d+) days? allowed/,'المهلة $1 يوم')
 .replace(/(\d+)d\b/g,'$1 يوم').replace(/(\d+) days?\b/g,'$1 يوم').replace(/(\d+) selected/,'$1 محدد')
 .replace('events · Last 7 days, not delivery receipts','حدث في آخر 7 أيام، وليست إيصالات تسليم')
 .replace(/(\d+) events?\b/,'$1 حدث').replace(/(\d+) alerts?\b/,'$1 تنبيه')
 .replace(' active · ',' نشط · ').replace(/ profiles?$/,' ملف').replace(/(\d+) of (\d+) on/,'$1 من $2 مفعّل')
 .replace(/^Save /,'حفظ ').replace(/^Unsave /,'إلغاء حفظ ').replace(/^Share /,'مشاركة ').replace(/^Filters ·/,'الفلاتر ·')
 .replace('added ','أُدرج في ').replace('due ','آخر موعد ').replace('Known use','استخدام مؤكد').replace('Not listed','غير مدرجة')
 .replace('Last check','آخر فحص').replace('Coverage ·','التغطية ·').replace('Search ·','بحث ·');
 return a===v?s:s.replace(v,()=>a)
}
const localizePage=(()=>{
 const originals=new WeakMap();
 const attrs=['title','aria-label','placeholder'];
 function localizeNode(n){
  if(n.nodeType===3){
   if(n.parentElement?.matches('.bodytext,.headline,.report h1,pre,.assessment p')&&/[ء-ي]/.test(n.data)){
    const pattern=/CVE-\d{4}-\d{4,}|\([A-Za-z][A-Za-z0-9 +\/.\-]{1,52}\)|\b(?:[a-zA-Z]+)?\d+\.\d+(?:\.\d+)+(?:[-+]\w+)?/g;
    let start=0;const frag=document.createDocumentFragment();
    for(const m of n.data.matchAll(pattern)){
     frag.append(n.data.slice(start,m.index));
     const b=document.createElement('bdi');b.dir='ltr';b.textContent=m[0];frag.append(b);start=m.index+m[0].length;
    }
    if(start){frag.append(n.data.slice(start));n.replaceWith(frag);return}
   }
   if(!n.parentElement||n.parentElement.closest('script,style,pre,textarea,.headline,.bodytext,.ident h3,.report h1,.prInfo strong,.viewrow b,.prPreview b,.prPreview strong,.vendor,.logo,.entry b,[translate=no]'))return;
   const a=arLabel(n.data);if(a!==n.data){originals.set(n,n.data);n.data=a}return
  }
  if(n.nodeType!==1||n.matches('svg,script,style'))return;
  for(const k of attrs)if(n.hasAttribute(k)){
   const v=n.getAttribute(k),t=arLabel(v);if(t!==v){const saved=originals.get(n)||{};saved[k]=v;originals.set(n,saved);n.setAttribute(k,t)}
  }
  n.childNodes.forEach(localizeNode)
 }
 function restore(n){
  const saved=originals.get(n);
  if(saved){
   if(n.nodeType===3)n.data=saved;
   else for(const [key,value] of Object.entries(saved))n.setAttribute(key,value);
   originals.delete(n);
  }
  n.childNodes.forEach(restore);
 }
 const observer=new MutationObserver(batch=>{for(const m of batch)if(m.type==='childList')m.addedNodes.forEach(localizeNode);else localizeNode(m.target)});
 return (enabled,render)=>{
  observer.disconnect();
  render?.();
  if(!enabled){restore(document.body);return}
  localizeNode(document.body);
  observer.observe(document.body,{childList:true,subtree:true,characterData:true,attributes:true,attributeFilter:attrs});
 }
})();
localizePage(arabic);
let archiveReady=false,loadingOlder=false;
async function startArchive(){
 if(!arabic||archiveReady||loadingOlder)return;
 loadingOlder=true;
 try{
  const v=await getJSON('./alerts.ar.json',30000);
  if(v?.language!=='ar'||!v.events)return;
  arabicCatalog={...v.events,...arabicCatalog};archiveReady=true;
  if(!arabic)return;
  refreshTranslations();
 }catch{}finally{loadingOlder=false}
}
