window.I18N_LANG="pl";window.I18N_LANGS={"pl": "Polski", "en": "English", "ro": "Română", "bg": "Български", "hu": "Magyar"};window.I18N_DICT={};
(function(){
var L=window.I18N_LANG||'pl',D=window.I18N_DICT||{};
document.documentElement.lang=L;
window.T=function(s){return s;};
if(L==='pl')return;
var EX=new Map(),BK=new Map(),WILD=[],RPAT=[],memo=new Map(),done=new WeakMap();
var INLINE={B:1,STRONG:1,I:1,EM:1,CODE:1,A:1,SPAN:1,SMALL:1,KBD:1,U:1,SUP:1,SUB:1,BR:1,MARK:1};
var ATTRS=['placeholder','title','aria-label','alt'];
function esc(s){return s.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');}
function norm(s){return s.replace(/\s+/g,' ').trim();}
Object.keys(D).forEach(function(k){
  var v=D[k];if(!v)return;
  if(!/\{\d+\}/.test(k)){EX.set(k,v);return;}
  var order=[],re='^'+k.split(/(\{\d+\})/).map(function(p){var m=/^\{(\d+)\}$/.exec(p);if(m){order.push(+m[1]);return '([^<>]*?)';}return esc(p);}).join('')+'$';
  re=re.replace(/^\^\(\[\^<>\]\*\?\) /,'^([^<>]*?) ?').replace(/ \(\[\^<>\]\*\?\)\$$/,' ?([^<>]*?)$');
  var pt={re:new RegExp(re),order:order,out:v,lit:k.replace(/\{\d+\}/g,'').length},pre=k.split('{')[0];
  if(k.indexOf('<')>=0)RPAT.push(pt);else if(pre.length>=2){var b=pre.slice(0,2);(BK.get(b)||BK.set(b,[]).get(b)).push(pt);}else WILD.push(pt);
});
function bylit(a,b){return b.lit-a.lit;}
BK.forEach(function(a){a.sort(bylit);});WILD.sort(bylit);RPAT.sort(bylit);
function fill(p,m,depth){
  return p.out.replace(/\{(\d+)\}/g,function(_,i){var j=p.order.indexOf(+i);var v=j<0?'':m[j+1];
    if(depth<5&&/[A-Za-zÀ-ɏ]/.test(v)){var t=norm(v),r=lookup(t,depth+1);if(r!=null)return v.replace(t,r);}return v;}).trim();
}
function lookup(s,depth){
  depth=depth||0;
  if(memo.has(s))return memo.get(s);
  var r=EX.has(s)?EX.get(s):null;
  if(r==null&&s.indexOf('<')<0){
    var c=(BK.get(s.slice(0,2))||[]).concat(WILD);
    for(var i=0;i<c.length;i++){var m=c[i].re.exec(s);if(m){r=fill(c[i],m,depth);break;}}
    if(r==null&&depth<5)r=pieces(s,depth);
  }else if(r==null){
    for(var i=0;i<RPAT.length;i++){var m=RPAT[i].re.exec(s);if(m){r=fill(RPAT[i],m,depth);break;}}
  }
  if(memo.size>20000)memo.clear();
  memo.set(s,r);return r;
}
// tekst sklejony z kilku kawałków: ikona/liczba z przodu, znaki na końcu, kilka zdań, części „ · ” / „; ”
function pieces(s,depth){
  var m=/^([^A-Za-z\u00C0-\u024F\u0400-\u04FF„"(<#]+)(.+)$/.exec(s),r;
  if(m&&(r=lookup(m[2],depth+1))!=null)return m[1]+r;
  m=/^(.+?)([\s.,:;!?…]+)$/.exec(s);
  if(m&&/[A-Za-z]/.test(m[1])&&(r=lookup(m[1],depth+1))!=null)return r+m[2];
  var marks=[[/([.!?:])(\s+)(?=[A-Z\u00C0-\u024F„"(⚠✅⛔❗ℹ])/g,'$1\u0001$2\u0001'],[/(\s+·\s+)/g,'\u0001$1\u0001'],[/(;\s+)/g,'\u0001$1\u0001']];
  for(var i=0;i<marks.length;i++){
    var parts=s.replace(marks[i][0],marks[i][1]).split('\u0001');if(parts.length<3)continue;
    var hit=false,out='';
    for(var j=0;j<parts.length;j++){
      if(j%2){out+=parts[j];continue;}
      var t=parts[j]?lookup(parts[j],depth+1):null;if(t!=null)hit=true;out+=t!=null?t:parts[j];
    }
    if(hit)return out;
  }
  return null;
}
function tr(s){if(typeof s!=='string'||!/[A-Za-zÀ-ɏ]/.test(s))return s;
  return s.split('\n').map(function(line){var t=norm(line);if(!t)return line;var r=lookup(t);if(r==null)return line;
    return line.match(/^\s*/)[0]+r+line.match(/\s*$/)[0];}).join('\n');}
window.T=tr;
function text(n){
  var d=n.data;if(done.get(n)===d||!/[A-Za-zÀ-ɏ]/.test(d))return;
  var r=tr(d);if(r!==d)n.data=r;done.set(n,n.data);
}
function attrs(el){
  for(var i=0;i<ATTRS.length;i++){var a=el.getAttribute(ATTRS[i]);if(a){var r=tr(a);if(r!==a)el.setAttribute(ATTRS[i],r);}}
  if(el.tagName==='INPUT'&&(el.type==='button'||el.type==='submit')&&el.value){var v=tr(el.value);if(v!==el.value)el.value=v;}
  if(el.tagName==='OPTGROUP'&&el.label){var g=tr(el.label);if(g!==el.label)el.label=g;}
}
function richKey(el){
  var out='';
  for(var c=el.firstChild;c;c=c.nextSibling){
    if(c.nodeType===3)out+=c.data;
    else if(c.nodeType===1){
      if(!INLINE[c.tagName]||c.id)return null;
      var tg=c.tagName.toLowerCase();
      if(tg==='br'){out+='<br>';continue;}
      var k=richKey(c);if(k===null)return null;out+='<'+tg+'>'+k+'</'+tg+'>';
    }
  }
  return out;
}
function rich(el,r){
  var orig={},used={};
  el.querySelectorAll('*').forEach(function(e){(orig[e.tagName]=orig[e.tagName]||[]).push(e);});
  var frag=document.createDocumentFragment(),stack=[frag],parts=r.split(/(<\/?[a-z]+>)/);
  for(var i=0;i<parts.length;i++){
    var p=parts[i];if(!p)continue;
    var m=/^<(\/?)([a-z]+)>$/.exec(p);
    if(!m){stack[stack.length-1].appendChild(document.createTextNode(p));continue;}
    var T=m[2].toUpperCase();
    if(m[1]){if(stack.length>1)stack.pop();continue;}
    var e=document.createElement(T),src=(orig[T]||[])[used[T]=(used[T]||0)];used[T]++;
    if(src)for(var a=0;a<src.attributes.length;a++)e.setAttribute(src.attributes[a].name,src.attributes[a].value);
    stack[stack.length-1].appendChild(e);if(T!=='BR')stack.push(e);
  }
  while(el.firstChild)el.removeChild(el.firstChild);
  el.appendChild(frag);
  el.querySelectorAll('*').forEach(attrs);
  var w=document.createTreeWalker(el,NodeFilter.SHOW_TEXT);for(var n;(n=w.nextNode());)done.set(n,n.data);
}
function walk(n){
  if(n.nodeType===3){var p=n.parentNode;if(p&&(p.nodeName==='SCRIPT'||p.nodeName==='STYLE'||p.nodeName==='TEXTAREA'))return;text(n);return;}
  if(n.nodeType!==1)return;
  var tg=n.tagName;
  if(tg==='SCRIPT'||tg==='STYLE'||tg==='TEXTAREA'||n.hasAttribute('data-noi18n'))return;
  attrs(n);
  if(n.firstElementChild){
    var k=richKey(n);
    if(k!==null){var t=norm(k);if(t&&done.get(n)!==t){var r=lookup(t);if(r!=null){rich(n,r);done.set(n,norm(richKey(n)||''));return;}}}
  }
  for(var c=n.firstChild;c;c=c.nextSibling)walk(c);
}
function isRich(el){return el&&el.nodeType===1&&el.firstElementChild&&richKey(el)!==null;}
var obs=new MutationObserver(function(recs){
  var seen=new Set();
  function go(n){if(n&&n.isConnected&&!seen.has(n)){seen.add(n);var e=n.nodeType===1?n:n.parentElement;
    if(e&&e.closest('[data-noi18n]'))return;walk(n);}}
  for(var i=0;i<recs.length;i++){
    var r=recs[i],t=r.target;
    if(r.type==='attributes'){if(t.isConnected&&!t.closest('[data-noi18n]'))attrs(t);continue;}
    if(r.type==='characterData'){go(isRich(t.parentNode)?t.parentNode:t);continue;}
    if(isRich(t)){go(t);continue;}
    for(var j=0;j<r.addedNodes.length;j++)go(r.addedNodes[j]);
  }
  obs.takeRecords();
});
obs.observe(document.documentElement,{childList:true,subtree:true,characterData:true,attributes:true,attributeFilter:ATTRS.concat(['value'])});
if(document.body)walk(document.body);
document.addEventListener('DOMContentLoaded',function(){walk(document.body);document.title=tr(document.title);obs.takeRecords();});
var A=window.alert,C=window.confirm,P=window.prompt;
window.alert=function(m){return A.call(window,tr(m));};
window.confirm=function(m){return C.call(window,tr(m));};
window.prompt=function(m,d){return P.call(window,tr(m),d);};
})();
