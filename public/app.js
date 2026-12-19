"use strict";
/* PhishGuard frontend. Detection mirrors detector.py (same rules/weights).
   When the backend is running, scans also POST to /api/* and persist in
   SQLite; on static hosting (GitHub Pages) everything runs client-side
   and history lives in localStorage. */

const URGENCY=["urgent","immediately","act now","within 24 hours","account suspended","account will be closed","verify now","final warning","limited time","expires today","action required","deactivated","blocked"];
const CREDENTIAL=["password","otp","one-time password","pin","cvv","login credentials","verify your account","confirm your identity","update your kyc","bank details","card number","net banking"];
const MONEY=["you have won","lottery","prize","claim your reward","free gift","refund","cashback","upi","qr code","scan to receive","processing fee","advance payment","registration fee"];
const GENERIC=["dear customer","dear user","dear valued","dear account holder","dear sir/madam"];
const THREAT=["legal action","police","arrest","court","penalty","fine will be charged"];
const BRANDS=["paypal","amazon","microsoft","google","apple","netflix","hdfc","sbi","icici","axis","paytm","phonepe","instagram","facebook","whatsapp"];
const SHORTENERS=new Set(["bit.ly","tinyurl.com","t.co","goo.gl","rb.gy","cutt.ly","is.gd","shorturl.at"]);
const RISKY_TLD=[".xyz",".top",".click",".loan",".work",".zip",".mov",".gq",".tk",".ml",".cf"];

const flag=(category,points,title,evidence)=>({category,points,title,evidence});
function verdict(s){return s>=65?"Likely phishing":s>=40?"Suspicious":s>=18?"Low risk — stay alert":"Looks genuine";}
function result(flags){
  const categories={};
  flags.forEach(f=>categories[f.category]=Math.min(100,(categories[f.category]||0)+f.points*2));
  const score=Math.min(100,flags.reduce((a,f)=>a+f.points,0));
  return{score,verdict:verdict(score),categories,red_flags:flags};
}
function analyseUrl(raw){
  raw=(raw||"").trim();const flags=[];
  if(!raw)return result([flag("url",0,"Empty URL","Nothing was provided to analyse.")]);
  let u;try{u=new URL(/:\/\//.test(raw)?raw:"http://"+raw);}catch(e){return result([flag("url",20,"Unparseable URL","The link could not be parsed at all.")]);}
  const host=u.hostname.toLowerCase();
  if(u.protocol!=="https:")flags.push(flag("url",12,"Not HTTPS","Traffic to this site is not encrypted."));
  if(/^\d{1,3}(\.\d{1,3}){3}$/.test(host))flags.push(flag("url",25,"Raw IP address host",host+" is an IP address, not a named domain."));
  if(SHORTENERS.has(host))flags.push(flag("url",18,"URL shortener",host+" hides the real destination."));
  if(u.username)flags.push(flag("url",25,"'@' in URL authority","Everything before @ is ignored by browsers — classic disguise."));
  if(host.includes("xn--"))flags.push(flag("url",22,"Punycode domain","xn-- domains can imitate real brand names."));
  RISKY_TLD.forEach(t=>{if(host.endsWith(t))flags.push(flag("url",12,"High-abuse TLD","Domains ending "+t+" are frequently throwaway scam sites."));});
  if(host.split(".").length>4)flags.push(flag("url",10,"Many subdomains",host+" stacks subdomains to look official."));
  if((host.match(/-/g)||[]).length>=3)flags.push(flag("url",8,"Many hyphens in domain",host+" looks like an impersonation domain."));
  for(const b of BRANDS){if(host.includes(b)&&!host.endsWith(b+".com")&&!host.endsWith(b+".in")){
    flags.push(flag("brand",24,"Brand name in unofficial domain","'"+b+"' appears in "+host+", not the brand's own domain."));break;}}
  if(/(login|verify|secure|update|account|signin|kyc|otp)/i.test(u.pathname))
    flags.push(flag("url",10,"Credential-harvesting path","Path '"+u.pathname+"' suggests a fake login page."));
  if(raw.length>90)flags.push(flag("url",6,"Very long URL",raw.length+" characters — long URLs hide the real host."));
  if(!flags.length)flags.push(flag("url",0,"No URL red flags",host+" shows no common phishing URL traits."));
  return result(flags);
}
function analyseSender(raw){
  raw=(raw||"").trim();const flags=[];
  const m=raw.match(/[\w.+-]+@([\w-]+(?:\.[\w-]+)+)/);
  if(!m)return result([flag("sender",20,"No valid email address","Sender has no parseable email address.")]);
  const domain=m[1].toLowerCase(),local=raw.split("@")[0].toLowerCase(),
        display=raw.slice(0,m.index).replace(/["<]/g,"").trim().toLowerCase();
  const free=new Set(["gmail.com","yahoo.com","outlook.com","hotmail.com","rediffmail.com","proton.me"]);
  for(const b of BRANDS){if(display.includes(b)||local.includes(b)){
    if(free.has(domain))flags.push(flag("sender",30,"Brand impersonation from free mail","Claims to be '"+b+"' but sends from "+domain+"."));
    else if(!domain.endsWith(b+".com")&&!domain.endsWith(b+".in"))
      flags.push(flag("sender",26,"Brand name, wrong domain","'"+b+"' sender uses "+domain+"."));
    break;}}
  if(/(support|security|alert|verify|noreply|no-reply|admin|helpdesk)/.test(local)&&free.has(domain))
    flags.push(flag("sender",16,"Official-sounding mailbox on free mail","Real support teams use company domains."));
  if(/\d{4,}/.test(local))flags.push(flag("sender",8,"Random digits in address","Long digit runs suggest a throwaway account."));
  RISKY_TLD.forEach(t=>{if(domain.endsWith(t))flags.push(flag("sender",12,"High-abuse TLD","Sender domain ends "+t+"."));});
  if((domain.match(/-/g)||[]).length>=2)flags.push(flag("sender",8,"Hyphen-stuffed domain",domain+" looks auto-generated."));
  if(!flags.length)flags.push(flag("sender",0,"No sender red flags",domain+" shows no common impersonation traits."));
  return result(flags);
}
function analyseEmail(subject,sender,body){
  const text=(subject+"\n"+body).toLowerCase(),flags=[];
  [["urgency",URGENCY,9],["credential",CREDENTIAL,11],["money",MONEY,10],
   ["generic",GENERIC,8],["threat",THREAT,10]].forEach(([name,words,pts])=>{
    words.filter(w=>text.includes(w)).slice(0,3).forEach(hit=>
      flags.push(flag(name,pts,name[0].toUpperCase()+name.slice(1)+" language",'Found phrase: "'+hit+'".')));});
  (body.match(/https?:\/\/[^\s"'<>]+|www\.[^\s"'<>]+/g)||[]).slice(0,3).forEach(url=>{
    const sub=analyseUrl(url);
    if(sub.score>=18)flags.push(flag("url",Math.min(28,sub.score>>1),"Suspicious link in body",url+" scored "+sub.score+"/100 on its own."));});
  if(sender){const sub=analyseSender(sender);
    if(sub.score>=18)flags.push(flag("sender",Math.min(26,sub.score>>1),"Suspicious sender",sender+" scored "+sub.score+"/100 on its own."));}
  if(/\b(click here|tap here|click the link|open the attachment)\b/.test(text))
    flags.push(flag("urgency",8,"Pressure to click","Generic 'click here' call to action."));
  if(/\.(exe|scr|bat|js|vbs|zip|rar|iso|img)\b/.test(text))
    flags.push(flag("attachment",18,"Dangerous attachment type","Executable/archive attachment — common malware carrier."));
  if(!flags.length)flags.push(flag("content",0,"No content red flags","No urgency, credential, money or threat language found."));
  return result(flags);
}

/* ---------- history (localStorage; backend mirrors to SQLite) ---------- */
const HKEY="phishguard_history";
const history=()=>JSON.parse(localStorage.getItem(HKEY)||"[]");
function saveHistory(kind,label,res){
  const h=history();h.unshift({kind,label,score:res.score,verdict:res.verdict,at:new Date().toISOString()});
  localStorage.setItem(HKEY,JSON.stringify(h.slice(0,100)));renderStats();
}
async function postApi(path,payload){
  try{const r=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
      if(r.ok)return await r.json();}catch(e){/* static hosting: client-side only */}
  return null;
}

/* ---------- rendering helpers ---------- */
const $=s=>document.querySelector(s);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
function resultHtml(res){
  const colour=res.score>=65?"var(--red)":res.score>=40?"var(--amber)":"var(--lime)";
  const cats=Object.entries(res.categories).map(([k,v])=>
    `<div class="mono">${esc(k.toUpperCase())} ${v}/100</div><div class="bar"><i style="width:${v}%;background:${colour}"></i></div>`).join("");
  const flags=res.red_flags.map(f=>
    `<div class="flag"><b>${esc(f.title)}</b> <span class="mono">+${f.points} · ${esc(f.category)}</span><br>${esc(f.evidence)}</div>`).join("");
  return `<div class="result"><div class="score" style="color:${colour}">${res.score}<span style="font-size:1rem">/100</span></div>
    <div class="mono">${esc(res.verdict.toUpperCase())}</div>
    <div class="bar"><i style="width:${res.score}%;background:${colour}"></i></div>${cats}${flags}</div>`;
}
function renderStats(){
  const h=history(),bad=h.filter(x=>x.score>=40).length;
  $("#stats").innerHTML=[["Scans this browser",h.length],["Flagged suspicious+",bad],
    ["Checkers","3"],["Awareness modules","6"]]
    .map(([k,v])=>`<div class="stat"><b>${v}</b><span class="mono">${k.toUpperCase()}</span></div>`).join("");
}

/* ---------- Spam Lab: labelled test samples, analysis only ---------- */
const SPAM={
 "Bank KYC":{subject:"[TEST] Urgent: Your account will be blocked — update KYC now",
   sender:"HDFC Bank <hdfc-kyc-alert@gmail.com>",
   body:"Dear Customer, your account is suspended. Verify now and update your KYC immediately within 24 hours or it will be closed. Click here: http://hdfc-secure-verify.xyz/login and enter your password, OTP and card number."},
 "Prize / lottery":{subject:"[TEST] You have won a lottery prize — claim your reward",
   sender:"Rewards Team <winner-claims1234@yahoo.com>",
   body:"Dear valued user, you have won a free gift prize. Pay a small processing fee to claim your reward. Act now, limited time: https://bit.ly/claim-prize-now"},
 "Credential theft":{subject:"[TEST] Security alert: confirm your identity",
   sender:"Microsoft Support <microsoft-security@outlook.com>",
   body:"Dear user, unusual sign-in detected. Verify your account immediately or it will be deactivated. Enter your login credentials here: http://microsoft-verify-account.top/signin"},
 "CEO / professor fraud":{subject:"[TEST] Urgent confidential task — do not tell anyone",
   sender:"Director Office <director.office.helpdesk@gmail.com>",
   body:"I am in a meeting. Buy gift cards urgently and send the codes. This is confidential, act now and do not call me."},
 "Refund / UPI QR":{subject:"[TEST] Refund approved — scan QR code to receive",
   sender:"Refund Desk <refund-support@rediffmail.com>",
   body:"Dear customer, your refund and cashback are ready. Scan the QR code with your UPI app to receive the money immediately."},
 "Job scam":{subject:"[TEST] Selected! Pay registration fee to confirm your job",
   sender:"HR Team <hr-jobs-2026@gmail.com>",
   body:"Congratulations, you are selected. Pay the registration fee and advance payment today to confirm. Limited time offer, act now."},
 "Parcel delivery":{subject:"[TEST] Parcel held — pay customs fee",
   sender:"Courier Support <parcel-alert@delivery-update.click>",
   body:"Dear customer, your parcel is blocked. Pay the penalty fee immediately: http://parcel-customs-pay.click/verify or legal action will follow."},
 "Crypto giveaway":{subject:"[TEST] Double your crypto — official giveaway",
   sender:"Crypto Team <giveaway@crypto-double.work>",
   body:"Send crypto and get double back. Claim your reward now, expires today: https://crypto-double.work/claim"}};
const GENUINE={subject:"Semester timetable and lab schedule",
  sender:"Department Office <office@university.edu.in>",
  body:"Hello everyone, the updated timetable is attached to the notice board and the student portal. Labs run as scheduled this week. Please check the portal for room changes. Regards, Department Office."};

/* ---------- awareness / safety / quiz content ---------- */
const MODULES=[
 ["1 · Urgency & fear","Scammers manufacture deadlines: 'account blocked in 24 hours', 'legal action'. Real institutions give you time and a way to verify independently. Pause is your first defence."],
 ["2 · Sender impersonation","Display names are free to fake. Always read the actual address after @. A bank writing from gmail.com is not your bank."],
 ["3 · Look-alike links","hdfc-secure-verify.xyz is not hdfcbank.com. Hover or long-press links, read the domain right-to-left, and type official addresses yourself."],
 ["4 · Credential harvesting","No genuine bank, college or company asks for passwords, OTP, PIN or CVV by email. Anyone who does is stealing them."],
 ["5 · Money lures","Lottery wins, refunds via QR code, job offers asking a fee: money that asks for money first is a scam. You never scan a QR code to RECEIVE money."],
 ["6 · Attachments & QR codes",".exe/.zip/.iso attachments and 'scan to receive' QR codes are malware and payment traps. Verify through official channels before opening anything."]];
const QUIZ=[
 ["A bank email asks you to share your OTP to 'stop fraud'. You should…",["Share it quickly","Never share OTP with anyone","Share only half"],1,"Banks never ask for OTP. Sharing it hands the scammer your account."],
 ["'Dear Customer, verify within 24 hours or account closed' is a sign of…",["Good service","Urgency manipulation","A system update"],1,"Manufactured urgency stops you thinking. Slow down and verify independently."],
 ["Which sender is most trustworthy?",["HDFC Bank <alerts@gmail.com>","HDFC Bank <alerts@hdfcbank.com>","HDFC <hdfc-secure.xyz>"],1,"Read the domain after @ — it must be the organisation's real domain."],
 ["To receive a UPI refund you must…",["Scan a QR code","Enter your PIN","Neither — receiving needs no scan or PIN"],2,"QR + PIN means you are PAYING. Receiving money needs neither."],
 ["A job offer asks a registration fee before joining. This is…",["Normal process","A classic job scam","A deposit you get back"],1,"Genuine employers never charge candidates to join."],
 ["The safest way to open your bank site from an email is…",["Click the email link","Type the official address yourself","Use the shortened link"],1,"Links can be disguised. Typing the address removes the trap."],
 ["An attachment named invoice.pdf.exe is…",["A PDF","An executable program in disguise","A compressed file"],1,"The real extension is .exe — a program, likely malware."],
 ["You clicked a phishing link and entered your password. First step?",["Wait and watch","Change password from a clean device + enable 2FA","Reply asking them to delete it"],1,"Act fast: new password, 2FA, sign out sessions, tell your bank."]];

/* ---------- sections ---------- */
const SECTIONS={
 "Check Email":()=>`<section><div class="ghost">01</div><p class="mono lime">EMAIL CHECKER</p>
   <h2>Analyse a suspicious email</h2>
   <label>Subject</label><input id="e-subject" placeholder="Subject line">
   <label>Sender</label><input id="e-sender" placeholder="Name <address@example.com>">
   <label>Body</label><textarea id="e-body" placeholder="Paste the email body here"></textarea>
   <button class="act" id="e-go">Analyse email</button>
   <button class="ghostbtn" id="e-phish">Load phishing sample</button>
   <button class="ghostbtn" id="e-real">Load genuine sample</button>
   <div id="e-out"></div></section>`,
 "Check Link":()=>`<section><div class="ghost">02</div><p class="mono lime">URL CHECKER</p>
   <h2>Analyse a link before you click</h2>
   <label>URL</label><input id="u-url" placeholder="https://example.com/login">
   <button class="act" id="u-go">Analyse link</button><div id="u-out"></div></section>`,
 "Check Sender":()=>`<section><div class="ghost">03</div><p class="mono lime">SENDER CHECKER</p>
   <h2>Who really sent it?</h2>
   <label>Sender</label><input id="s-sender" placeholder="HDFC Bank <alerts@gmail.com>">
   <button class="act" id="s-go">Analyse sender</button><div id="s-out"></div></section>`,
 "Spam Lab":()=>`<section><div class="ghost">04</div><p class="mono lime">SPAM LAB · ANALYSIS ONLY</p>
   <h2>Generate labelled test spam &amp; score it</h2>
   <p>Samples are marked [TEST], generated locally, analysed instantly and
   <b>never sent to anyone</b>. Use them to see exactly which red flags fire.</p>
   <label>Category</label><select id="lab-cat">${Object.keys(SPAM).map(k=>`<option>${k}</option>`).join("")}</select>
   <button class="act" id="lab-go">Generate &amp; analyse</button><div id="lab-out"></div></section>`,
 "Awareness":()=>`<section><div class="ghost">05</div><p class="mono lime">AWARENESS MODULES</p>
   <h2>Six phishing techniques to recognise</h2>
   <div class="grid">${MODULES.map(([t,b])=>`<div class="card"><h3>${t}</h3><p>${b}</p></div>`).join("")}</div></section>`,
 "Safety":()=>`<section><div class="ghost">06</div><p class="mono lime">SAFETY TIPS &amp; RECOVERY</p>
   <h2>Stay safe, and recover if caught</h2><div class="grid">
   <div class="card"><h3>Everyday checklist</h3><p>Pause on urgency · read the sender domain · type official URLs yourself · never share OTP/PIN/CVV · enable 2FA · keep apps updated · verify money requests on a call.</p></div>
   <div class="card"><h3>If you clicked / paid</h3><p>1) Change passwords from a clean device, enable 2FA. 2) Call your bank, freeze cards/UPI. 3) Report at cybercrime.gov.in or 1930 (golden hour matters). 4) Keep screenshots and transaction IDs as evidence.</p></div>
   </div></section>`,
 "Quiz":()=>`<section><div class="ghost">07</div><p class="mono lime">AWARENESS QUIZ</p>
   <h2>Eight questions. No pressure.</h2><div id="quiz"></div></section>`,
 "Report":()=>`<section><div class="ghost">08</div><p class="mono lime">REPORT A SCAM</p>
   <h2>Draft a report</h2>
   <label>What happened (title)</label><input id="r-title">
   <label>Details (sender, link, amount, time)</label><textarea id="r-details"></textarea>
   <label>Your contact (optional)</label><input id="r-contact">
   <button class="act" id="r-go">Create report draft</button><div id="r-out"></div></section>`,
 "History":()=>`<section><div class="ghost">09</div><p class="mono lime">SCAN HISTORY</p>
   <h2>Your scans in this browser</h2><div id="hist"></div>
   <button class="ghostbtn" id="hist-clear">Clear history</button></section>`,
 "Architecture":()=>`<section><div class="ghost">10</div><p class="mono lime">FULL-STACK ARCHITECTURE</p>
   <h2>How PhishGuard is built</h2>
   <pre>Browser (public/ HTML+CSS+JS, portfolio UI)
   |  fetch JSON
Backend (server.py — Python stdlib http.server, zero dependencies)
   |-- detector.py     weighted rules -> score, verdict, red flags
   |-- gmail_client.py Gmail API, OAuth2 refresh token, READ-ONLY scope
   |-- SQLite          scans + reports tables
API: POST /api/scan/email | /api/scan/url | /api/scan/sender
     GET  /api/history    | POST /api/report | GET /api/gmail/scan</pre>
   <p>Static hosting (GitHub Pages) serves the frontend; every checker,
   Spam Lab and quiz runs client-side. The Gmail inbox scan needs the
   backend running with your own OAuth credentials in environment
   variables — see the README. No credentials are stored in this repo.</p></section>`
};

function wire(name){
  if(name==="Check Email"){
    $("#e-phish").onclick=()=>{const s=SPAM["Bank KYC"];
      $("#e-subject").value=s.subject;$("#e-sender").value=s.sender;$("#e-body").value=s.body;};
    $("#e-real").onclick=()=>{$("#e-subject").value=GENUINE.subject;
      $("#e-sender").value=GENUINE.sender;$("#e-body").value=GENUINE.body;};
    $("#e-go").onclick=async()=>{
      const p={subject:$("#e-subject").value,sender:$("#e-sender").value,body:$("#e-body").value};
      const res=(await postApi("/api/scan/email",p))||analyseEmail(p.subject,p.sender,p.body);
      saveHistory("email",p.subject||p.sender,res);$("#e-out").innerHTML=resultHtml(res);};
  }
  if(name==="Check Link")$("#u-go").onclick=async()=>{
    const url=$("#u-url").value;
    const res=(await postApi("/api/scan/url",{url}))||analyseUrl(url);
    saveHistory("url",url,res);$("#u-out").innerHTML=resultHtml(res);};
  if(name==="Check Sender")$("#s-go").onclick=async()=>{
    const sender=$("#s-sender").value;
    const res=(await postApi("/api/scan/sender",{sender}))||analyseSender(sender);
    saveHistory("sender",sender,res);$("#s-out").innerHTML=resultHtml(res);};
  if(name==="Spam Lab")$("#lab-go").onclick=()=>{
    const s=SPAM[$("#lab-cat").value];
    const res=analyseEmail(s.subject,s.sender,s.body);
    saveHistory("generated",s.subject,res);
    $("#lab-out").innerHTML=`<div class="result"><p class="mono lime">GENERATED SAMPLE — [TEST], NOT SENT</p>
      <p><b>Subject:</b> ${esc(s.subject)}<br><b>From:</b> ${esc(s.sender)}</p>
      <p>${esc(s.body)}</p></div>`+resultHtml(res);};
  if(name==="Quiz"){
    let i=0,score=0;const box=$("#quiz");
    const show=()=>{ if(i>=QUIZ.length){box.innerHTML=
        `<div class="result"><div class="score">${score}/${QUIZ.length}</div>
         <p>${score>=7?"Sharp eyes — scammers will struggle with you.":score>=4?"Decent. Re-read the awareness modules and retry.":"Start with the awareness modules, then try again."}</p></div>`;return;}
      const [q,opts,ans,why]=QUIZ[i];
      box.innerHTML=`<p class="mono">QUESTION ${i+1}/${QUIZ.length} · SCORE ${score}</p><h3>${esc(q)}</h3>`+
        opts.map((o,j)=>`<button class="quizopt" data-j="${j}">${esc(o)}</button>`).join("")+`<div id="q-why"></div>`;
      box.querySelectorAll(".quizopt").forEach(btn=>btn.onclick=()=>{
        const j=+btn.dataset.j,ok=j===ans;if(ok)score++;
        btn.classList.add(ok?"right":"wrong");
        box.querySelectorAll(".quizopt")[ans].classList.add("right");
        $("#q-why").innerHTML=`<div class="flag"><b>${ok?"Correct":"Not quite"}</b><br>${esc(why)}</div>
          <button class="act" id="q-next">${i+1<QUIZ.length?"Next question":"See score"}</button>`;
        $("#q-next").onclick=()=>{i++;show();};});};
    show();
  }
  if(name==="Report")$("#r-go").onclick=async()=>{
    const p={title:$("#r-title").value,details:$("#r-details").value,contact:$("#r-contact").value};
    await postApi("/api/report",p);
    const draft=`SCAM REPORT\nTitle: ${p.title}\nDetails: ${p.details}\nContact: ${p.contact}\n`+
      `Reported via PhishGuard. Also file at cybercrime.gov.in / call 1930 if money was lost.`;
    $("#r-out").innerHTML=`<div class="result"><pre>${esc(draft)}</pre>
      <button class="ghostbtn" id="r-copy">Copy draft</button></div>`;
    $("#r-copy").onclick=()=>navigator.clipboard&&navigator.clipboard.writeText(draft);};
  if(name==="History"){
    const h=history();
    $("#hist").innerHTML=h.length?`<table><tr><th>When</th><th>Kind</th><th>Input</th><th>Score</th><th>Verdict</th></tr>`+
      h.map(x=>`<tr><td>${esc(x.at.slice(0,19).replace("T"," "))}</td><td>${esc(x.kind)}</td>
        <td>${esc(x.label)}</td><td>${x.score}</td><td>${esc(x.verdict)}</td></tr>`).join("")+"</table>"
      :"<p>No scans yet. Run a checker first.</p>";
    $("#hist-clear").onclick=()=>{localStorage.removeItem(HKEY);renderStats();show("History");};
  }
}
function show(name){
  document.querySelectorAll("#tabs button").forEach(b=>b.classList.toggle("on",b.textContent===name));
  $("#app").innerHTML=SECTIONS[name]();wire(name);
}
$("#tabs").innerHTML=Object.keys(SECTIONS).map(n=>`<button>${n}</button>`).join("");
document.querySelectorAll("#tabs button").forEach(b=>b.onclick=()=>show(b.textContent));
renderStats();show("Check Email");
