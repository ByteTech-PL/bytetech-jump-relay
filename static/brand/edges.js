// Match the path to the rendered card, including text reflow and language changes.
(() => {
  const ns='http://www.w3.org/2000/svg';
  // Paint just four thin strips. Adjacent gradients meet at the corners;
  // their shared speed comes from the actual perimeter after text reflow.
  const beams=new WeakMap();
  function stop(card){
    const state=beams.get(card);
    if(!state.motion.length)return;
    const progress=state.motion[0].currentTime||0;
    state.phase=(state.phase+progress/state.duration)%1;
    for(const a of state.motion)a.cancel();
    state.motion=[];
  }
  function run(card){
    const s=beams.get(card);
    if(reduce.matches||!s.w||!s.h||s.motion.length||!card.classList.contains('edge-running'))return;
    const length=2*(s.w+s.h);
    s.duration=Math.max(8000,Math.min(21000,7.6*length));
    let distance=0;
    for(const [i,bar] of [...s.wrap.children].entries()){
      const side=i%2?s.h:s.w;
      const r=Math.min(s.radius,(length-side)/2);
      const project=d=>'translate'+(i%2?'Y':'X')+'('+((i>1?side-d:d)-r)+'px)';
      const end=project(side+r);
      const anim=bar.animate([
        {transform:project(-r),offset:0},
        {transform:end,offset:(side+2*r)/length},
        {transform:end,offset:1}
      ],{duration:s.duration,iterations:Infinity,iterationStart:(1+s.phase+(r-distance)/length)%1});
      if(document.documentElement.classList.contains('paused'))anim.pause();
      s.motion.push(anim);
      distance+=side;
    }
  }
  const visible=new IntersectionObserver(entries=>{
    for(const {target:card,isIntersecting} of entries){
      card.classList.toggle('edge-running',isIntersecting);
      if(isIntersecting)run(card);
      else stop(card);
    }
  });
  const resize=new ResizeObserver(entries=>{
    for(const {target:card} of entries){
      const svg=card.querySelector(':scope > .light-guide');
      const w=card.offsetWidth-1,h=card.offsetHeight-1;
      if(!svg||w<=0||h<=0)continue;
      const cut=parseFloat(getComputedStyle(card).getPropertyValue('--cut'));
      const state=beams.get(card);
      if(state){
        stop(card);
        state.w=w+1;state.h=h+1;
        state.radius=Math.min(132,Math.max(75,w*.2),(w+h)/2);
        state.wrap.style.setProperty('--span',2*state.radius+'px');
        run(card);
      }
      const rail=svg.querySelector('.rail');
      if(card.classList.contains('instrument')){
        const k=cut+1;
        rail.setAttribute('d','M'+k+' 1 H'+(w-k)+' L'+w+' '+k+' V'+(h-k)+' L'+(w-k)+' '+h+
          ' H'+k+' L1 '+(h-k)+' V'+k+' Z');
        const arm=Math.min(32,w*.07);
        const corners=[];
        for(const sx of [1,-1])for(const sy of [1,-1]){
          const x=sx===1?1:w, y=sy===1?1:h;
          corners.push('M'+(x+sx*(arm+cut))+' '+y+' h'+(-sx*arm)+' l'+(-sx*cut)+' '+(sy*cut)+' v'+(sy*arm));
        }
        svg.querySelector('.corner').setAttribute('d',corners.join(' '));
        continue;
      }
      rail.setAttribute('d','M1 1 H'+(w-cut)+' L'+w+' '+(cut+1)+' V'+h+' H'+(cut+1)+' L1 '+(h-cut)+' Z');
      svg.querySelector('.corner').setAttribute('d',
        'M'+(w-cut-8)+' 1 h8 l'+cut+' '+cut+' v8 M'+(cut+9)+' '+h+' h-8 l-'+cut+' -'+cut+' v-8');
    }
  });
  function mount(card,i){
    const svg=document.createElementNS(ns,'svg');
    svg.setAttribute('aria-hidden','true');
    svg.setAttribute('class','light-guide');
    for(const name of ['rail','corner']){
      const path=document.createElementNS(ns,'path');
      path.setAttribute('class',name);
      svg.append(path);
    }
    card.classList.add('edge-card');
    resize.observe(card);
    const wrap=document.createElement('i');
    wrap.className='edge-sweep';
    wrap.setAttribute('aria-hidden','true');
    for(let n=0;n<4;n++)wrap.append(document.createElement('s'));
    beams.set(card,{wrap,motion:[],phase:(i*.382+.13)%1});
    if(card.classList.contains('instrument'))card.append(svg,wrap);
    else card.prepend(svg,wrap);
    visible.observe(card);
  }
  const reduce=matchMedia('(prefers-reduced-motion: reduce)');
  const toggles=document.querySelectorAll('[data-pause-effects]');
  const page=document.documentElement;
  let manual=false;
  try { manual=localStorage.getItem('bt.motion')==='off'; } catch {}
  const cards=[...document.querySelectorAll('.edge-card')];
  function update(){
    page.classList.toggle('paused',manual||reduce.matches||document.hidden);
    for(const toggle of toggles){
      toggle.setAttribute('aria-pressed',String(manual||reduce.matches));
      toggle.disabled=reduce.matches;
    }
    for(const card of cards){
      const state=beams.get(card);
      if(!state)continue;
      if(reduce.matches)stop(card);
      else if(card.classList.contains('edge-running')){
        run(card);
        for(const a of state.motion)page.classList.contains('paused')?a.pause():a.play();
      }
    }
  }
  for(const toggle of toggles)toggle.addEventListener('click',()=>{
    manual=!manual;
    try { localStorage.setItem('bt.motion',manual?'off':'on'); } catch {}
    update();
  });
  document.addEventListener('visibilitychange',update);
  reduce.addEventListener('change',update);
  const dividerObserver=new IntersectionObserver(entries=>{
    for(const entry of entries)entry.target.classList.toggle('outside-view',!entry.isIntersecting);
  });
  document.querySelectorAll('.bt-divider').forEach(section=>dividerObserver.observe(section));
  cards.forEach(mount);
  update();
})();
