// Demo interfejsu Panelu ACB (GitHub Pages): zamiast serwera odpowiada na zapytania strony danymi zebranymi
// przez tools/demo_capture.py z panelu działającego na fikcyjnych danych. Odczyty działają, akcje nie.
(function(){
'use strict';
const F=window.DEMO_FIXTURES, META=window.DEMO_META;
const DEMO_MSG='To jest wersja demonstracyjna - akcje są wyłączone. Interfejs pokazuje fikcyjne dane.';
const DAY=86400000;

// daty przesuwamy o pełne tygodnie od dnia zebrania danych - dni tygodnia (weekendy) się zgadzają
const pad=n=>String(n).padStart(2,'0');
const iso=d=>d.getFullYear()+'-'+pad(d.getMonth()+1)+'-'+pad(d.getDate());
const stamp=d=>iso(d)+' '+pad(d.getHours())+':'+pad(d.getMinutes())+':'+pad(d.getSeconds());
const midnight=s=>{const [y,m,d]=s.slice(0,10).split('-').map(Number);return new Date(y,m-1,d);};
const SHIFT=Math.max(0,Math.floor(Math.round((midnight(iso(new Date()))-midnight(META.captured))/DAY)/7)*7);
const DATE_RE=/^(\d{4}-\d{2}-\d{2})/;
function shiftStr(s,days){const m=DATE_RE.exec(s);if(!m)return s;
  const d=midnight(m[1]);d.setDate(d.getDate()+days);return iso(d)+s.slice(10);}
// święta i dni wolne są przypięte do kalendarza - ich nie przesuwamy
const KEEP=new Set(['free','holidays','created','date_built']);
function shift(v,days){
  if(!days)return v;
  if(typeof v==='string')return shiftStr(v,days);
  if(Array.isArray(v))return v.map(x=>shift(x,days));
  if(v&&typeof v==='object'){const o={};for(const k in v)o[k]=KEEP.has(k)?v[k]:shift(v[k],days);return o;}
  return v;
}
const clone=v=>JSON.parse(JSON.stringify(v));
const fx=k=>F[k]===undefined?undefined:shift(clone(F[k]),SHIFT);

// --- odpowiedzi liczone na miejscu ---
const people=()=>((F['/api/people']||{}).people||[]);
const deptOf=card=>{const p=people().find(x=>x.card===card);return p?p.dept_id:null;};
function byPerson(q,card){
  if(q.get('card')&&card!==q.get('card'))return false;
  const dep=q.get('dept');
  if(dep==='none')return !!card&&deptOf(card)==null;
  if(dep)return String(deptOf(card))===dep;
  return true;
}
function logPage(q){
  const all=fx('/api/log*'),from=q.get('from'),to=q.get('to');
  const rows=all.rows.filter(r=>byPerson(q,r.card)&&(!from||r.time>=from)&&(!to||r.time<=to+' 23:59:59'));
  const pages=Math.max(1,Math.ceil(rows.length/50)),page=Math.min(Math.max(1,+q.get('page')||1),pages);
  return {rows:rows.slice((page-1)*50,page*50),total:rows.length,page,pages,sync:all.sync};
}
function worktime(q){
  const all=fx('/api/worktime*'),today=iso(new Date());
  const from=q.get('from')||today.slice(0,8)+'01',to=q.get('to')||today;
  const free=all.free||{};
  let work=0;
  for(let d=midnight(from);iso(d)<=to;d.setDate(d.getDate()+1)){
    const s=iso(d);if(s<=today&&d.getDay()%6!==0&&!free[s])work++;}
  const rows=all.rows.filter(r=>byPerson(q,r.card)).map(r=>{
    const days=r.days.filter(d=>d.date>=from&&d.date<=to);
    const seconds=days.reduce((a,d)=>a+d.seconds,0);
    const late=days.filter(d=>d.late>0);
    const norm=r.norm_day*work;
    return Object.assign({},r,{days,seconds,days_worked:days.filter(d=>d.seconds>0).length,
      overtime:days.reduce((a,d)=>a+d.overtime,0),late_count:late.length,
      late_minutes:late.reduce((a,d)=>a+d.late,0),
      absent:r.absent.filter(x=>x>=from&&x<=to),norm_seconds:norm,balance:seconds-norm,
      issues:days.reduce((a,d)=>a+d.sessions.filter(s=>s.state==='no_out').length+d.stray.length,0)});
  });
  return Object.assign({},all,{from,to,rows,seconds:rows.reduce((a,r)=>a+r.seconds,0),
    work_days:work,work_days_total:work,generated:stamp(new Date())});
}
function users(q){
  const d=fx('/api/users'),k=(q.get('q')||'').toLowerCase();
  if(k)d.users=d.users.filter(u=>(u.name+' '+u.card).toLowerCase().includes(k));
  return d;
}
function status(){const s=fx('/api/status');s.clock=s.server_time=stamp(new Date());return s;}
function active(){const a=fx('/api/active');if(a.active)a.active.clock=a.active.server_time=stamp(new Date());return a;}

// podgląd na żywo: co kilkanaście sekund ktoś odbija kartę
const live={events:[],seq:0};
(function(){
  const base=fx('/api/live');live.events=base.events;live.seq=base.seq;live.tpl=base;
})();
function liveTick(){
  const us=((F['/api/users']||{}).users||[]).filter(u=>u.validity==='ok');
  if(!us.length)return;
  const u=us[Math.floor(Math.random()*us.length)],r=Math.random();
  const door=u.dept==='Magazyn'&&r<0.5?2:1;
  const kind=r<0.08?'denied':r<0.55?'in':'out';
  const doorName=door===2?'Magazyn':'Wejście główne';
  live.events.push({seq:++live.seq,ctrl:live.tpl.events[0]?live.tpl.events[0].ctrl:'',record:0,time:stamp(new Date()),
    card:u.card,name:u.name,dept:u.dept||'',door,door_name:doorName,kind,
    text:kind==='denied'?'odmowa (wejście): poza godzinami wejścia':kind==='in'?'wejście':'wyjście',
    blocked:false,alert:kind==='denied'});
  if(live.events.length>60)live.events.shift();
}
setInterval(liveTick,14000+Math.random()*6000);
function liveGet(q){const after=+q.get('after')||0;
  return {events:live.events.filter(e=>e.seq>after).slice(-50),other_alerts:[],seq:live.seq,state:'on',error:'',
    doors_open:live.tpl.doors_open||[]};}

function discover(){
  const sv=(F['/api/saved']||{}).saved||[];
  return {subnet:'192.168.1.0/24',local_ip:'192.168.1.25',count:sv.length,controllers:sv.map(s=>({
    host:s.host,login_ok:true,model:s.model,verified:true,device_no:s.device_no,driver:'V6.62.51215',
    udp:{mask:'255.255.255.0',mac:'00:1A:2B:'+s.device_no.slice(-6).replace(/(..)(?=.)/g,'$1:'),gateway:'192.168.1.1',
      firmware:'V6.62'},reachable:true}))};
}

const GET={'/api/log':logPage,'/api/worktime':worktime,'/api/users':users,'/api/status':status,'/api/active':active,
  '/api/live':liveGet};
const POST={'/api/discover':discover,'/api/select':active,'/api/logout':()=>({ok:true}),
  '/api/autoadd/state':()=>fx('POST /api/autoadd/state'),'/api/swipe/sync':()=>fx('POST /api/swipe/sync'),
  '/api/saved/check':()=>({ok:true})};
const CLEAN=['card','dept','from','to','place','q','name'];

function answer(path,q,method){
  if(method!=='GET'){
    if(POST[path])return [200,POST[path](q)];
    return [403,{error:DEMO_MSG}];
  }
  if(GET[path])return [200,GET[path](q)];
  // dokładnie takie zapytanie, potem bez pustych i nieistotnych parametrów, potem sama ścieżka
  const keep=[...q.entries()].filter(([k,v])=>v!==''&&!CLEAN.includes(k)&&k!=='card');
  for(const k of [path+(q.toString()?'?'+q.toString():''),path+(keep.length?'?'+new URLSearchParams(keep):''),path]){
    const v=fx(k);if(v!==undefined)return [200,v];
  }
  if(path==='/api/cards/candidates')return [200,{candidates:[]}];
  if(path==='/api/cards/last-denied')return [200,{card:'',time:''}];
  demoNotice();
  return [404,{error:'Niedostępne w wersji demonstracyjnej'}];
}

const realFetch=window.fetch.bind(window);
window.fetch=async function(input,init){
  const url=new URL(typeof input==='string'?input:input.url,location.href);
  const path=url.pathname.replace(/^.*?(\/api\/)/,'/api/');
  if(!path.startsWith('/api/'))return realFetch(input,init);
  const method=((init&&init.method)||'GET').toUpperCase();
  let q=url.searchParams;
  if(SHIFT&&(q.get('from')||q.get('to'))){q=new URLSearchParams(q);
    ['from','to'].forEach(k=>{if(q.get(k)&&path!=='/api/log'&&path!=='/api/worktime')q.set(k,shiftStr(q.get(k),-SHIFT));});}
  const [code,body]=answer(path,q,method);
  await new Promise(r=>setTimeout(r,60+Math.random()*120));
  return new Response(JSON.stringify(body),{status:code,headers:{'Content-Type':'application/json'}});
};

// wydruki (lista ewakuacyjna, karta czasu pracy) i pliki do pobrania potrzebują serwera
const realOpen=window.open;
window.open=function(u){if(typeof u==='string'&&/^\/(print|api)\//.test(u)){demoNotice('Wydruki i eksport działają w pełnej wersji panelu.');return null;}
  return realOpen.apply(window,arguments);};

let noticeAt=0;
function demoNotice(extra){
  if(Date.now()-noticeAt<1500)return;noticeAt=Date.now();
  const el=document.getElementById('demoNote');if(!el)return;
  el.textContent=extra||'Wersja demonstracyjna - akcje są wyłączone.';el.classList.add('show');
  clearTimeout(el._t);el._t=setTimeout(()=>el.classList.remove('show'),3500);
}

// pasek „DEMO” u góry strony
function banner(){
  const st=document.createElement('style');
  st.textContent='#demoBar{position:relative;z-index:7;background:#7c3aed;color:#fff;font:600 13px/1.4 system-ui,sans-serif;'
    +'padding:7px 16px;text-align:center}#demoBar a{color:#fff}'
    +'#demoNote{position:fixed;left:50%;bottom:76px;transform:translate(-50%,20px);opacity:0;transition:.25s;z-index:1001;'
    +'background:#7c3aed;color:#fff;padding:10px 16px;border-radius:10px;font:600 14px/1.4 system-ui,sans-serif;'
    +'box-shadow:0 6px 24px #0008;max-width:calc(100vw - 32px);text-align:center;pointer-events:none}'
    +'#demoNote.show{opacity:1;transform:translate(-50%,0)}';
  document.head.appendChild(st);
  const bar=document.createElement('div');bar.id='demoBar';bar.setAttribute('data-noi18n','');
  bar.innerHTML='WERSJA DEMONSTRACYJNA · fikcyjne dane, akcje wyłączone · Spreest - Panel ACB v'+META.version;
  document.body.prepend(bar);
  const n=document.createElement('div');n.id='demoNote';n.setAttribute('data-noi18n','');document.body.appendChild(n);
}
if(document.body)banner();else document.addEventListener('DOMContentLoaded',banner);
})();
