const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
/* ---- Data layer (localStorage stands in for a database) ---- */
const DB={get(k,d){try{const v=JSON.parse(localStorage.getItem(k));return v??d}catch(e){return d}},
          set(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}};
let users=DB.get('tm_users',[]),tasks=DB.get('tm_tasks',[]),session=DB.get('tm_session',null);
let q='',filt='all',scope='mine',editing=null,mode='login';
const PALS={teal:['#0f766e','#f3ecdf','Teal & beige'],sage:['#4e7253','#f1ead8','Sage & cream'],clay:['#b4532f','#f4e3cf','Terracotta & sand'],plum:['#7b3f61','#f6e4e4','Plum & blush'],dusk:['#e0a43a','#1f2421','Amber & charcoal']};
let pal=DB.get('tm_pal','teal');if(!PALS[pal])pal='teal';
function applyPal(){try{pal==='teal'?document.documentElement.removeAttribute('data-palette'):document.documentElement.setAttribute('data-palette',pal)}catch(e){}}
const palHtml=()=>`<div class="pals">${Object.entries(PALS).map(([k,v])=>`<button class="sw ${k===pal?'on':''}" data-p="${k}" title="${v[2]}" aria-label="${v[2]}" style="background:linear-gradient(135deg,${v[0]} 50%,${v[1]} 50%)"></button>`).join('')}</div>`;
function bindPal(){document.querySelectorAll('[data-p]').forEach(b=>b.onclick=()=>{pal=b.dataset.p;DB.set('tm_pal',pal);applyPal();render();toast(PALS[pal][2]+' theme on','info',0,'theme')})}
const uid=()=>Math.random().toString(36).slice(2,10);
const me=()=>session&&session.exp>Date.now()?users.find(u=>u.id===session.id):null;
/* ---- Authentication: salted SHA-256 hash + expiring session ---- */
const STORE_OK=(()=>{try{localStorage.setItem('_t','1');localStorage.removeItem('_t');return true}catch(e){return false}})();
let draft={name:'',email:''};
/* Pure-JS SHA-256, used when crypto.subtle is unavailable (e.g. pages opened over plain http) */
function sha256js(m){const r=(x,n)=>(x>>>n)|(x<<(32-n)),K=[],H=[];let n=2,c=0;
  while(c<64){let p=true;for(let i=2;i*i<=n;i++)if(n%i===0){p=false;break}if(p){if(c<8)H.push(Math.floor((Math.sqrt(n)%1)*4294967296)>>>0);K.push(Math.floor((Math.cbrt(n)%1)*4294967296)>>>0);c++}n++}
  const d=[...new TextEncoder().encode(m)],bits=d.length*8;d.push(128);while(d.length%64!==56)d.push(0);
  for(let i=7;i>=0;i--)d.push(i>3?0:(bits>>>(i*8))&255);
  const h=H.slice(),w=new Array(64);
  for(let o=0;o<d.length;o+=64){
    for(let i=0;i<16;i++)w[i]=((d[o+i*4]<<24)|(d[o+i*4+1]<<16)|(d[o+i*4+2]<<8)|d[o+i*4+3])>>>0;
    for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2];w[i]=(w[i-16]+(r(x,7)^r(x,18)^(x>>>3))+w[i-7]+(r(y,17)^r(y,19)^(y>>>10)))>>>0}
    let [a,b,c2,d2,e,f,g,k]=h;
    for(let i=0;i<64;i++){const t1=(k+(r(e,6)^r(e,11)^r(e,25))+((e&f)^(~e&g))+K[i]+w[i])>>>0,t2=((r(a,2)^r(a,13)^r(a,22))+((a&b)^(a&c2)^(b&c2)))>>>0;k=g;g=f;f=e;e=(d2+t1)>>>0;d2=c2;c2=b;b=a;a=(t1+t2)>>>0}
    [a,b,c2,d2,e,f,g,k].forEach((v,i)=>{h[i]=(h[i]+v)>>>0})}
  return h.map(x=>x.toString(16).padStart(8,'0')).join('')}
async function hash(p,s){const t=s+p;
  try{if(window.crypto&&crypto.subtle){const b=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(t));return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('')}}catch(e){}
  return sha256js(t)}
async function register(name,email,pw){
  name=name.trim();email=email.trim().toLowerCase();
  if(!name)return'Please enter your name.';
  if(!/^\S+@\S+\.\S+$/.test(email))return'Enter a valid email address.';
  if(pw.length<6)return'Password needs at least 6 characters.';
  if(users.some(u=>u.email===email))return'That email is already registered. Try logging in.';
  const salt=uid(),u={id:uid(),name,email,salt,hash:await hash(pw,salt),role:users.length?'user':'admin'};
  users.push(u);DB.set('tm_users',users);login2(u);
}
async function login(email,pw){
  email=email.trim().toLowerCase();
  if(!email||!pw)return'Enter your email and password.';
  const u=users.find(x=>x.email===email);
  if(!u)return'No account found for that email. Use Register to create one.';
  if(u.hash!==await hash(pw,u.salt))return'Incorrect password.';
  login2(u);
}
function login2(u){session={id:u.id,exp:Date.now()+864e5};DB.set('tm_session',session);scope='mine';mode='login';draft={name:'',email:''};render();toast('Welcome, '+u.name.split(' ')[0]+'!','ok',0,'hello');remind()}
function logout(){session=null;DB.set('tm_session',null);mode='login';render();toast('You\u2019ve been logged out','info',0,'bye')}
/* ---- Authorization: users touch only their own tasks; admin touches all ---- */
const can=(t)=>{const u=me();return u&&(u.role==='admin'||t.owner===u.id)};
function visible(){const u=me();return tasks.filter(t=>(u.role==='admin'&&scope==='all')||t.owner===u.id)
  .filter(t=>filt==='all'||t.status===filt)
  .filter(t=>(t.title+t.desc).toLowerCase().includes(q.toLowerCase()))
  .sort((a,b)=>(a.due||'9').localeCompare(b.due||'9'))}
/* ---- Real-time: BroadcastChannel pushes changes to other open tabs ---- */
const ch='BroadcastChannel' in window?new BroadcastChannel('tm'):null;
function persist(){DB.set('tm_tasks',tasks);ch&&ch.postMessage('changed')}
if(ch)ch.onmessage=()=>{users=DB.get('tm_users',[]);tasks=DB.get('tm_tasks',[]);session=DB.get('tm_session',null);const busy=!me()&&document.activeElement&&document.activeElement.closest&&document.activeElement.closest('#app');if(!busy){render();if(me())toast('Updated live from another tab','info')}};
function toast(m,type,undo,j){type=type||'ok';jingle(j||{ok:'add',info:'info',warn:'warn',bad:'err'}[type]);let C=$('#toasts');if(!C){C=document.createElement('div');C.id='toasts';C.setAttribute('role','status');C.setAttribute('aria-live','polite');document.body.appendChild(C)}
 const t=document.createElement('div'),ms=undo?6000:3800,ic={ok:'✓',info:'i',warn:'!',bad:'×'}[type]||'i';t.className='tt '+type;t.innerHTML=`<span class='ti'>${ic}</span><span class='tm'></span>`;t.querySelector('.tm').textContent=m;
 let h;function close(){clearTimeout(h);if(t.dataset.c)return;t.dataset.c=1;t.classList.add('out');setTimeout(()=>t.remove(),250)}
 if(undo){const u=document.createElement('button');u.className='tu';u.textContent='Undo';u.onclick=()=>{undo();close()};t.appendChild(u)}
 const x=document.createElement('button');x.className='tx';x.setAttribute('aria-label','Dismiss');x.textContent='×';x.onclick=close;t.appendChild(x);
 const bar=document.createElement('i');bar.className='tbar';bar.style.animationDuration=ms+'ms';t.appendChild(bar);
 C.appendChild(t);while(C.children.length>4)C.firstChild.remove();h=setTimeout(close,ms)}
function remind(){const u=me();if(!u)return;const n=tasks.filter(t=>t.owner===u.id&&t.status!=='done'&&t.due&&days(t.due)<0).length;if(n)setTimeout(()=>toast(n+(n>1?' tasks are':' task is')+' overdue','warn'),900)}
/* ---- Original critter stickers ---- */
const CR=[{n:'Sprout',c:'#7cc576',b:'#e6f4c8',f:'sprout'},{n:'Ember',c:'#f08a4b',b:'#ffe3b0',f:'flame'},{n:'Dewdrop',c:'#6ab7e0',b:'#dff3fb',f:'drop'},{n:'Zap',c:'#f4d04b',b:'#fff3bf',f:'bolt'},{n:'Mochi',c:'#f2a6c0',b:'#ffe6ef',f:'ears'},{n:'Pebble',c:'#a39a8c',b:'#e4ded2',f:'spikes'},{n:'Gloom',c:'#8b6fc4',b:'#d9cdf2',f:'horn'},{n:'Puff',c:'#c9dcee',b:'#ffffff',f:'cloud'},{n:'Moss',c:'#5aa38a',b:'#d3eee2',f:'shell'},{n:'Dusk',c:'#7a4f86',b:'#e9d3ee',f:'moon'},{n:'Sunny',c:'#f2b84b',b:'#fff0c6',f:'star'},{n:'Berry',c:'#d9566d',b:'#ffd9df',f:'wing'}];
function critter(k){const o=CR.find(x=>x.n===k)||CR[0],c=o.c,F={
sprout:`<path d='M24 16C22 6 12 6 11 10c5 0 9 2 13 6zM24 16c2-10 12-10 13-6-5 0-9 2-13 6z' fill='#4e9a52'/>`,
flame:`<path d='M24 2c6 7 8 11 4 16h-8c-4-5-2-9 4-16z' fill='#ff7a3d'/><path d='M24 9c3 4 3 6 1 9h-2c-2-3-2-5 1-9z' fill='#ffd166'/>`,
drop:`<path d='M24 3c5 7 7 10 3 15h-6c-4-5-2-8 3-15z' fill='#9ad7f2'/>`,
bolt:`<path d='M12 22L7 4l11 11zM36 22l5-18-11 11z' fill='#f4d04b'/>`,
ears:`<ellipse cx='13' cy='13' rx='5' ry='9' fill='${c}'/><ellipse cx='35' cy='13' rx='5' ry='9' fill='${c}'/>`,
spikes:`<path d='M12 16l3-10 5 9zM20 13l4-11 4 11zM28 15l5-9 3 10z' fill='#7d7467'/>`,
horn:`<path d='M20 15l4-13 4 13z' fill='#ffd166'/>`,
cloud:`<circle cx='14' cy='14' r='7' fill='#fff'/><circle cx='24' cy='10' r='8' fill='#fff'/><circle cx='34' cy='14' r='7' fill='#fff'/>`,
shell:`<ellipse cx='24' cy='31' rx='20' ry='16' fill='#3f7f6a'/>`,
moon:`<path d='M30 3a10 10 0 1 0 0 16 8 8 0 1 1 0-16z' fill='#ffe08a'/>`,
star:`<path d='M24 2l2.5 6 6.5.5-5 4 1.7 6.5-5.7-3.7-5.7 3.7 1.7-6.5-5-4 6.5-.5z' fill='#ffd166'/>`,
wing:`<path d='M8 26c-8-4-6-14 0-14 2 4 2 9 4 12zM40 26c8-4 6-14 0-14-2 4-2 9-4 12z' fill='#f4a3b0'/>`};
return `<svg viewBox='0 0 48 48' role='img' aria-label='${o.n}'><g stroke='#2b2230' stroke-width='1.8' stroke-linejoin='round'>${F[o.f]}<ellipse cx='24' cy='29' rx='16' ry='15' fill='${c}' stroke-width='2.2'/></g><ellipse cx='24' cy='35' rx='9' ry='7' fill='${o.b}'/><circle cx='18' cy='26' r='2.6' fill='#2b2230'/><circle cx='30' cy='26' r='2.6' fill='#2b2230'/><circle cx='18.8' cy='25.2' r='.9' fill='#fff'/><circle cx='30.8' cy='25.2' r='.9' fill='#fff'/><circle cx='12.5' cy='31' r='2.4' fill='#ff8fa3' opacity='.7'/><circle cx='35.5' cy='31' r='2.4' fill='#ff8fa3' opacity='.7'/><path d='M21 31q3 3 6 0' fill='none' stroke='#2b2230' stroke-width='1.8' stroke-linecap='round'/></svg>`}
let icon='Sprout';
function drawEmo(){const b=$('#emo');b.innerHTML=CR.map(x=>x.n).map(e=>`<button type="button" class="${e===icon?'on':''}" data-i="${e}" aria-label="${e}" title="${e}">${critter(e)}</button>`).join('');b.querySelectorAll('button').forEach(x=>x.onclick=()=>{icon=x.dataset.i;drawEmo()})}
function confetti(){if(matchMedia('(prefers-reduced-motion:reduce)').matches)return;for(let i=0;i<24;i++){const s=document.createElement('span');s.className='cf';s.innerHTML=critter(CR[i%CR.length].n);s.style.left=Math.random()*100+'vw';s.style.animationDelay=Math.random()*.5+'s';document.body.appendChild(s);setTimeout(()=>s.remove(),2600)}}
/* ---- Jingles (Web Audio, no files) ---- */
let AC=null,muted=DB.get('tm_mute',false);
function snd(){if(muted)return null;try{AC=AC||new (window.AudioContext||window.webkitAudioContext)();if(AC.state==='suspended')AC.resume();return AC}catch(e){return null}}
function tone(f,t0,d,type,v,slide){const a=snd();if(!a)return;const o=a.createOscillator(),g=a.createGain(),s=a.currentTime+t0;o.type=type||'sine';o.frequency.setValueAtTime(f,s);if(slide)o.frequency.exponentialRampToValueAtTime(slide,s+d);g.gain.setValueAtTime(.0001,s);g.gain.exponentialRampToValueAtTime(v||.12,s+.01);g.gain.exponentialRampToValueAtTime(.0001,s+d);o.connect(g);g.connect(a.destination);o.start(s);o.stop(s+d+.02)}
const J={pop:()=>tone(420+Math.random()*300,0,.09,'sine',.18,120),tick:()=>tone(900,0,.04,'sine',.04),
 add:()=>[523,659,784].forEach((f,i)=>tone(f,i*.08,.18,'triangle',.12)),edit:()=>[600,720].forEach((f,i)=>tone(f,i*.07,.14,'sine',.1)),
 done:()=>[523,659,784,1047].forEach((f,i)=>tone(f,i*.09,.25,'triangle',.13)),del:()=>tone(400,0,.2,'sawtooth',.06,150),
 err:()=>{tone(180,0,.14,'square',.07);tone(150,.14,.18,'square',.07)},warn:()=>[440,440].forEach((f,i)=>tone(f,i*.12,.1,'square',.05)),
 info:()=>tone(880,0,.12,'sine',.1),hello:()=>[392,523,659,784].forEach((f,i)=>tone(f,i*.1,.3,'sine',.12)),bye:()=>[659,523,392].forEach((f,i)=>tone(f,i*.1,.25,'sine',.1)),
 theme:()=>[660,880].forEach((f,i)=>tone(f,i*.06,.1,'sine',.1)),combo:()=>[784,988,1175,1568].forEach((f,i)=>tone(f,i*.07,.2,'triangle',.12))};
function jingle(k){try{J[k]&&J[k]()}catch(e){}}
addEventListener('pointerdown',e=>{const b=e.target.closest&&e.target.closest('.btn');if(!b)return;jingle('tick');if(RM)return;const r=b.getBoundingClientRect(),s=document.createElement('span'),d=Math.max(r.width,r.height)*2;s.className='rip';s.style.cssText=`width:${d}px;height:${d}px;left:${e.clientX-r.left-d/2}px;top:${e.clientY-r.top-d/2}px`;b.appendChild(s);setTimeout(()=>s.remove(),600)});
/* ---- Bubbles ---- */
const RM=matchMedia('(prefers-reduced-motion:reduce)').matches;
const BS=[];let mx=-999,my=-999,popped=0,fresh=null;
function spawn(first){const L=$('#bub');if(!L||RM)return;const r=26+Math.random()*38,b=document.createElement('div'),has=Math.random()<.45,nm=CR[Math.floor(Math.random()*CR.length)].n;b.className='bb';b.style.width=b.style.height=r*2+'px';if(has)b.innerHTML=critter(nm);L.appendChild(b);BS.push({el:b,r,x:Math.random()*innerWidth,y:first?Math.random()*innerHeight:innerHeight+r+10,vx:(Math.random()-.5)*.4,vy:-(.3+Math.random()*.5),nm:has?nm:null,ph:Math.random()*6})}
function tick(t){for(const b of BS){const d=Math.hypot(b.x-mx,b.y-my);b.el.classList.toggle('hot',d<b.r+8);if(d<b.r+70){b.vx*=.8;b.vy*=.9}b.vx*=.95;b.vy+=(-.5-b.vy)*.03;b.vx+=Math.sin(t/1200+b.ph)*.01;b.x+=b.vx;b.y+=b.vy;if(b.x<b.r){b.x=b.r;b.vx=Math.abs(b.vx)}else if(b.x>innerWidth-b.r){b.x=innerWidth-b.r;b.vx=-Math.abs(b.vx)}if(b.y<-b.r*2){b.y=innerHeight+b.r+10;b.x=Math.random()*innerWidth;b.vy=-.4}b.el.style.transform=`translate(${b.x-b.r}px,${b.y-b.r}px)`}requestAnimationFrame(tick)}
function bubbles(){if(RM)return;for(let i=0;i<14;i++)spawn(true);requestAnimationFrame(tick);addEventListener('pointermove',e=>{mx=e.clientX;my=e.clientY;const c=e.target.closest&&e.target.closest('.task');document.querySelectorAll('.task.tl').forEach(x=>{if(x!==c){x.classList.remove('tl');x.style.transform=''}});if(c){const r=c.getBoundingClientRect(),px=(e.clientX-r.left)/r.width-.5,py=(e.clientY-r.top)/r.height-.5;c.classList.add('tl');c.style.transform=`perspective(700px) rotateX(${-py*10}deg) rotateY(${px*12}deg) translateY(-5px)`}})}
function burst(x,y,w){const L=$('#bub'),p=document.createElement('div');p.className='pop';p.style.cssText=`width:${w}px;height:${w}px;left:${x-w/2}px;top:${y-w/2}px`;L.appendChild(p);setTimeout(()=>p.remove(),500)}
addEventListener('pointerdown',e=>{mx=e.clientX;my=e.clientY;if(RM||!$('#bub')||e.target.closest('.card,button,input,select,textarea,dialog'))return;for(let i=BS.length-1;i>=0;i--){const b=BS[i];if(Math.hypot(e.clientX-b.x,e.clientY-b.y)<b.r+8){popBub(i);break}}burst(e.clientX,e.clientY,26)});
function popBub(i){const b=BS[i];jingle('pop');if(b.nm)setTimeout(()=>jingle('info'),130);burst(b.x,b.y,b.r*2);sparks(b.x,b.y);if(b.nm)release(b.x,b.y,b.nm);b.el.remove();BS.splice(i,1);popped++;score();if(popped%10===0)toast(popped+' bubbles popped!','info',0,'combo');setTimeout(spawn,700)}
function sparks(x,y){const L=$('#bub');for(let k=0;k<8;k++){const s=document.createElement('i'),a=k/8*6.283,d=40+Math.random()*30;s.className='sp';s.style.cssText=`left:${x}px;top:${y}px;--tx:${Math.cos(a)*d}px;--ty:${Math.sin(a)*d}px`;L.appendChild(s);setTimeout(()=>s.remove(),700)}const w=document.createElement('b');w.className='pw';w.textContent=['pop!','boop!','pip!','pow!'][Math.floor(Math.random()*4)];w.style.cssText=`left:${x}px;top:${y}px`;L.appendChild(w);setTimeout(()=>w.remove(),800)}
function release(x,y,nm){const L=$('#bub'),c=document.createElement('div');c.className='rel';c.innerHTML=critter(nm);c.style.cssText=`left:${x-28}px;top:${y-28}px`;L.appendChild(c);setTimeout(()=>c.remove(),1800)}
function score(){let s=$('#score');if(!s){s=document.createElement('div');s.id='score';document.body.appendChild(s)}s.textContent='Popped '+popped;s.classList.remove('bump');void s.offsetWidth;s.classList.add('bump')}
/* ---- CRUD ---- */
function openForm(t){editing=t?t.id:null;icon=t&&CR.some(x=>x.n===t.icon)?t.icon:'Sprout';drawEmo();$('#dtitle').textContent=t?'✏️ Edit task':'✨ New task';
  $('#f-title').value=t?t.title:'';$('#f-desc').value=t?t.desc:'';$('#f-due').value=t?t.due:'';$('#f-status').value=t?t.status:'todo';$('#ferr').textContent='';$('#dlg').showModal()}
function save(){
  const title=$('#f-title').value.trim();if(!title){$('#ferr').textContent='Give the task a title.';return}
  const data={title,icon,desc:$('#f-desc').value.trim(),due:$('#f-due').value,status:$('#f-status').value};
  if(editing){const t=tasks.find(x=>x.id===editing);if(!t||!can(t))return;Object.assign(t,data);toast('Task updated: “'+title+'”','info',0,'edit')}
  else{const nid=uid();fresh=nid;tasks.push({id:nid,owner:me().id,created:Date.now(),...data});toast('Task added: “'+title+'”','ok')}
  persist();$('#dlg').close();render();setTimeout(()=>{fresh=null},900);if(data.status==='done')confetti();
}
function del(id){const t=tasks.find(x=>x.id===id);if(!t||!can(t))return;const i=tasks.indexOf(t);tasks=tasks.filter(x=>x.id!==id);persist();render();toast('Deleted “'+t.title+'”','bad',()=>{tasks.splice(Math.min(i,tasks.length),0,t);persist();render();toast('Task restored','ok')},'del')}
function setStatus(id,s){const t=tasks.find(x=>x.id===id);if(t&&can(t)){t.status=s;persist();render();if(s==='done'){confetti();toast('Completed “'+t.title+'” — nice work!','ok',0,'done')}else toast('“'+t.title+'” moved to '+(s==='doing'?'In progress':'To do'),'info')}}
/* ---- Views ---- */
const days=d=>Math.ceil((new Date(d+'T23:59:59')-Date.now())/864e5);
function dueText(t){if(!t.due)return'';const n=days(t.due),f=new Date(t.due+'T00:00').toLocaleDateString(undefined,{day:'2-digit',month:'short',year:'numeric'});
  if(t.status==='done')return`✅ Due ${f}`;return n<0?`📅 Due ${f} · <span class="pill late">⏰ Overdue</span>`:`📅 Due ${f} · <span class="pill done">⏳ ${n} day${n===1?'':'s'} left</span>`}
function render(){
  const app=$('#app'),u=me();
  if(!u){app.innerHTML=`<div class="card auth"><div style="font-size:44px;line-height:1;margin-bottom:6px">🗂️✨</div><h1>Taskboard</h1><p style="color:var(--mute);margin:0">Create, update and track your tasks.</p><div style="margin-top:14px">${palHtml()}</div>
  <div class="tabs"><button class="btn ${mode==='login'?'':'ghost'}" data-m="login">👋 Log in</button><button class="btn ${mode==='register'?'':'ghost'}" data-m="register">🌟 Register</button></div>
  ${mode==='register'?'<label for="a-name">Name</label><input id="a-name" autocomplete="name">':''}
  <label for="a-email">Email</label><input id="a-email" type="email" autocomplete="email">
  <label for="a-pw">Password</label><input id="a-pw" type="password" autocomplete="${mode==='login'?'current-password':'new-password'}">
  <div class="err" id="aerr"></div><button class="btn" id="go" style="width:100%;margin-top:8px">${mode==='login'?'Log in':'Create account'}</button>
  ${mode==='register'&&!users.length?'<p style="font-size:13px;color:var(--mute)">The first account becomes the admin.</p>':''}${STORE_OK?'':'<p class="err">Browser storage is blocked, so accounts will not be kept after you close this tab.</p>'}</div>`;
    app.querySelectorAll('[data-m]').forEach(b=>b.onclick=()=>{if(nm)draft.name=nm.value;draft.email=em.value;mode=b.dataset.m;render()});
    const nm=$('#a-name'),em=$('#a-email');if(nm){nm.value=draft.name;nm.oninput=()=>{draft.name=nm.value}}em.value=draft.email;em.oninput=()=>{draft.email=em.value};
    const go=async()=>{const btn=$('#go');if(btn.disabled)return;btn.disabled=true;let r;
      try{r=mode==='login'?await login(em.value,$('#a-pw').value):await register(nm?nm.value:'',em.value,$('#a-pw').value)}catch(err){r='Something went wrong. Please try again.'}
      if(r){const e=$('#aerr'),b=$('#go');if(e)e.textContent=r;if(b)b.disabled=false;toast(r,'bad')}};
    $('#go').onclick=go;app.querySelectorAll('input').forEach(i=>i.onkeydown=e=>{if(e.key==='Enter')go()});bindPal();return}
  const mine=tasks.filter(t=>u.role==='admin'&&scope==='all'||t.owner===u.id),list=visible();
  const c=s=>mine.filter(t=>t.status===s).length,owner=id=>(users.find(x=>x.id===id)||{name:'Unknown'}).name;
  app.innerHTML=`<header><div><h1>🗂️ Taskboard</h1><div style="color:var(--mute);font-size:14px">Hi ${esc(u.name.split(' ')[0])} 👋 let’s get things done</div></div><div class="who">${palHtml()}<button class="btn ghost sm" id="mute" aria-label="Toggle sound">${muted?'Sound off':'Sound on'}</button><span>${esc(u.name)}</span><span class="pill">${u.role}</span><button class="btn ghost sm" id="out">🚪 Log out</button></div></header>
  <div class="stats"><div class="card"><b>${c('todo')}</b><span>📝 To do</span></div><div class="card"><b>${c('doing')}</b><span>🚀 In progress</span></div><div class="card"><b>${c('done')}</b><span>🎉 Done</span></div></div>
  <div class="bar"><input id="q" placeholder="🔍 Search tasks" value="${esc(q)}" aria-label="Search tasks">
  <select id="flt" aria-label="Filter by status"><option value="all">🌈 All statuses</option><option value="todo">📝 To do</option><option value="doing">🚀 In progress</option><option value="done">🎉 Done</option></select>
  ${u.role==='admin'?'<select id="scp" aria-label="Scope"><option value="mine">My tasks</option><option value="all">Everyone’s tasks</option></select>':''}
  <button class="btn" id="add">➕ New task</button></div>
  <div class="grid">${list.map(t=>`<div class="card task s-${t.status} ${t.id===fresh?'popin':''} ${t.status==='done'?'isdone':''}"><div class="row"><span class="pill ${t.status}">${{todo:'📝 To do',doing:'🚀 In progress',done:'🎉 Done'}[t.status]}</span>${t.owner!==u.id?`<span class="meta">${esc(owner(t.owner))}</span>`:''}</div>
  <div class="th"><div class="stk">${critter(t.icon)}</div><h3>${esc(t.title)}</h3></div>${t.desc?`<p>${esc(t.desc)}</p>`:''}<div class="meta">${dueText(t)}</div>
  <div class="row"><select class="sm-s" data-s="${t.id}" aria-label="Change status" style="width:auto;padding:6px 8px"><option value="todo">To do</option><option value="doing">In progress</option><option value="done">Done</option></select>
  <span><button class="btn ghost sm" data-e="${t.id}">✏️ Edit</button> <button class="btn red sm" data-d="${t.id}">🗑️ Delete</button></span></div></div>`).join('')}</div>
  ${list.length?'':`<div class="empty"><span class="big">${critter('Sprout')}</span>Nothing here yet. Plant your first task with ➕ New task.</div>`}`;
  $('#out').onclick=logout;bindPal();$('#mute').onclick=()=>{muted=!muted;DB.set('tm_mute',muted);if(!muted)jingle('info');render()};$('#add').onclick=()=>openForm();$('#flt').value=filt;$('#flt').onchange=e=>{filt=e.target.value;render()};
  const s=$('#scp');if(s){s.value=scope;s.onchange=e=>{scope=e.target.value;render()}}
  const qi=$('#q');qi.oninput=e=>{q=e.target.value;const p=e.target.selectionStart;render();const n=$('#q');n.focus();n.setSelectionRange(p,p)};
  app.querySelectorAll('[data-e]').forEach(b=>b.onclick=()=>openForm(tasks.find(t=>t.id===b.dataset.e)));
  app.querySelectorAll('[data-d]').forEach(b=>b.onclick=()=>del(b.dataset.d));
  app.querySelectorAll('[data-s]').forEach(x=>{x.value=tasks.find(t=>t.id===x.dataset.s).status;x.onchange=()=>setStatus(x.dataset.s,x.value)});
}
$('#dsave').onclick=save;$('#dcancel').onclick=()=>$('#dlg').close();applyPal();bubbles();remind();
render();
