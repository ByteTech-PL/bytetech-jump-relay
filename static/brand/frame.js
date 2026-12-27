/* Display-only artwork. No session data or telemetry is used. */
(() => {
  const ns = "http://www.w3.org/2000/svg";
  function svg(parent, tag, attributes) {
    const node = document.createElementNS(ns, tag);
    for (const [k,v] of Object.entries(attributes)) node.setAttribute(k, v);
    parent.append(node);
    return node;
  }
  function base(parent, type, viewBox) {
    const root = svg(parent, "svg", {class:type, viewBox, "aria-hidden":"true",focusable:"false"});
    return root;
  }
  function wire(parent, path, x, y, delay) {
    svg(parent,"path",{d:path, class:"frame-line"});
    svg(parent,"path",{d:path, pathLength:100, class:"frame-signal",style:"animation-delay:-"+delay+"s"});
    svg(parent,"circle",{cx:x,cy:y,r:3.1});
    svg(parent,"circle",{cx:x,cy:y,r:1.2,fill:"currentColor",stroke:"none"});
  }

  // Three pairs of circuits repeat the order of the C6 nodes.
  function traces(el, footer) {
    const rail = base(el,"frame-traces","0 0 1440 108");
    rail.setAttribute("preserveAspectRatio","none");
    const keys = ["sec","net","core","ai","ops","jeff"];
    for (let side=0;side<2;side++) {
      const group = svg(rail,"g", {transform:side?"translate(1440 0) scale(-1 1)":"translate(0 0)"});
      for (let i=0;i<3;i++) {
        const color = keys[side?5-i:i];
        const branch = svg(group,"g",{style:"color:var(--bt-c6-dark-"+color+")"});
        const end = (footer ? [440,533,634] : [182,319,453])[i];
        const y = footer ? 71+i*11 : 6+(i%2)*2;
        const to = y+(footer?8:9);
        const start = footer ? 0 : [0,210,345][i];
        wire(branch,`M${start} ${y}H${end-33}L${end-33+to-y} ${to}H${end}`,end,to,side*1.7+i*2.7);
      }
    }
  }

  function bridge(el) {
    const root = base(el,"frame-bridge","0 0 620 104");
    const skyline = svg(root,"g",{class:"frame-city"});
    for(let i=0;i<49;i++) {
      const x=18+i*12;
      const h=7+(i*19)%23 + (i%7===0?16:0);
      svg(skyline,"path",{d:`M${x} 80v-${h}h9v${h}`});
      if(i%3===0) svg(skyline,"path",{d:`M${x+4} ${78-h}v-5`});
    }
    const deck = svg(root,"g",{class:"frame-deck"});
    svg(deck,"path",{d:"M0 81H620M28 85H592M106 92H231M407 92H540M238 98H362M286 92H336"});
    for (const mirror of [false,true]) {
      const span = svg(deck,"g",{transform:mirror?"translate(620 0) scale(-1 1)":"translate(0 0)"});
      svg(span,"path",{d:"M38 81Q116 76 164 16Q220 66 310 66M158 88L162 10H166L170 88M161 44H167M158 78H170"});
      for(let i=1;i<12;i++){
        const t=i/12, u=1-t;
        const x=164*u*u+440*u*t+310*t*t, y=16*u*u+132*u*t+66*t*t;
        const a=38*u*u+232*u*t+164*t*t, b=81*u*u+152*u*t+16*t*t;
        svg(span,"path",{class:"frame-cable",d:`M${x.toFixed(1)} ${y.toFixed(1)}V81M${a.toFixed(1)} ${b.toFixed(1)}V81`});
      }
      svg(span,"circle",{cx:164,cy:10,r:3.4,fill:"currentColor",class:"frame-beacon"});
    }
    svg(root,"path",{d:"M0 81H620",pathLength:100,class:"frame-signal"});
  }

  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const observer = new IntersectionObserver(entries=>{
    for(const entry of entries) entry.target.classList.toggle("frame-visible",entry.isIntersecting);
  });
  document.querySelectorAll(".bt-mast,.bt-base").forEach(frame=>{
    const foot = frame.classList.contains("bt-base");
    traces(frame,foot);
    if(foot && frame.hasAttribute("data-net-bridge")) bridge(frame);
    observer.observe(frame);
    frame.addEventListener("pointermove",e=>{
      if(reduced.matches || document.documentElement.classList.contains("paused") || e.pointerType!=="mouse") return;
      const bounds=frame.getBoundingClientRect();
      frame.style.setProperty("--frame-x", (e.clientX-bounds.left)+"px");
      frame.style.setProperty("--frame-y", (e.clientY-bounds.top)+"px");
      frame.classList.add("frame-hover");
    });
    frame.addEventListener("pointerleave",()=>frame.classList.remove("frame-hover"));
  });

  // Reflect the section at the reading line, including short pages and back navigation.
  const links = [...document.querySelectorAll('.frame-nav a[href^="#"]')];
  const sections = links.map(a=>document.getElementById(a.hash.slice(1)));
  if (!links.length || sections.some(s=>!s)) return;
  let queued = false;
  function selectSection(){
    queued = false;
    const bottom = scrollY > 0 && innerHeight + scrollY >= document.documentElement.scrollHeight-2;
    let active = 0;
    sections.forEach((s,i)=>{ if(s.getBoundingClientRect().top<=innerHeight*.32)active=i; });
    if(bottom) {
      const requested=links.findIndex(link=>link.hash===location.hash);
      const nearTop=requested>=0 && sections[requested].getBoundingClientRect().top>=0;
      active=nearTop ? requested : sections.length-1;
    }
    links.forEach((a,i)=>{
      if(i===active)a.setAttribute("aria-current","location");
      else a.removeAttribute("aria-current");
    });
  }
  function schedule(){
    if(!queued){queued=true;requestAnimationFrame(selectSection)}
  }
  window.addEventListener("scroll",schedule,{passive:true});
  window.addEventListener("resize",schedule);
  window.addEventListener("hashchange",schedule);
  new ResizeObserver(schedule).observe(document.body);
  schedule();
})();
