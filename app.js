/* Scam Check interface: results, history, daily quiz, optional AI second opinion. */
var $=function(i){return document.getElementById(i)};
var CFG=window.SCAM_CHECK_CONFIG||{},AIU=String(CFG.AI_ENDPOINT||"").trim(),LASTTX="";
if(AIU&&!/^https:\/\/[^\s]+$/.test(AIU))AIU="";
function store(k,v){try{if(v===undefined)return JSON.parse(localStorage.getItem(k));localStorage.setItem(k,JSON.stringify(v))}catch(e){return null}}
var COM=["Report it: forward scam texts to 7726 (SPAM), then delete the message."],
TY={delivery:["Fake delivery or toll notice",["Don’t tap the link or pay anything.","Check status in the carrier’s own app, or type its website yourself.","Toll notice? Log in to your toll account directly."]],
account:["Fake account alert (phishing)",["Don’t sign in through the message.","Open the app or type the company’s website yourself to check for alerts.","Never read or send a code to anyone who contacts you."]],
family:["Family impersonation",["Call your relative on the number you already have.","Ask something only they would know, or use a family code word.","Never send money to a new number."]],
prize:["Prize or refund scam",["You can’t win what you didn’t enter. Ignore it.","Real prizes never ask for a fee up front."]],
invest:["Investment or crypto scam",["Never send money or crypto to someone you only know online.","Guaranteed returns don’t exist. Stop contact."]],
job:["Fake job offer",["Real employers never ask you to pay or to move to WhatsApp or Telegram.","Look up the company yourself and apply on its site."]],
tech:["Tech support or fake invoice",["Don’t call the number in the message.","Never install remote-access software for a caller.","Check any charge in your own bank app."]],
romance:["Romance or wrong-number scam",["Don’t continue the chat or move to another app.","Never send money, gift cards, or crypto to someone you haven’t met."]],
gov:["Government impersonation",["Agencies don’t demand gift cards, crypto, or payment by text.","Look up the agency’s real number yourself."]],
phish:["Phishing link",["Don’t tap the link.","Type the real company’s website yourself."]],
gen:["Suspicious message",["Don’t tap links or call numbers in it.","Contact the sender through a trusted channel."]]},
V={high:["Likely a scam","Strong warning signs. Don’t reply, tap links, call numbers in it, or send anything."],med:["Suspicious","Several warning signs. Verify through a trusted channel before you act."],low:["Some caution","A few things look off. Double-check before you act."],none:["No red flags found","Nothing suspicious stood out. That isn’t proof it’s safe, so stay careful."]},
LV={bad:"Dangerous",warn:"Caution",ok:"Official site",unk:"Unknown site, can’t verify"},HI=store("sc_h")||[];
function show(a,tx){
 var v=a.otp?["Looks like a verification code","Fine if you just asked for it. Never read or send it to anyone, even someone claiming to be the company."]:V[a.lv],cl=a.otp?"ok":{high:"bad",med:"wn",low:"wn",none:"ok"}[a.lv];
 $("vd").className="vd c-"+cl;$("vt").textContent=v[0];$("vs").textContent=v[1];$("pc").textContent=a.pct;$("rg").setAttribute("stroke-dasharray",Math.max(a.pct,3)+" 100");
 $("ty").hidden=!a.ty;if(a.ty)$("ty").textContent="Looks like: "+TY[a.ty][0];
 $("hl").className="msg";$("hl").innerHTML=a.html;
 $("sg").innerHTML=a.U.length?a.U.map(function(h){return"<li><b>"+esc(h.l)+"</b><br><span class=sm>"+esc(h.y)+"</span></li>"}).join(""):"<li>No common scam patterns found.</li>";
 $("lks").hidden=!a.K.length;
 $("lkl").innerHTML=a.K.slice(0,5).map(function(k){return"<div class=\"lk "+k.lv+"\"><b>"+esc(k.rd)+"</b> <span class=sm>("+LV[k.lv]+(k.o&&k.o!=="gov"?", "+cap(k.o):"")+")</span>"+(k.F.length?"<br><span class=sm>"+k.F.map(function(f){return esc(f[0])}).join("; ")+"</span>":"")+"</div>"}).join("");
 var acts=(a.ty?TY[a.ty][1]:a.lv==="none"?["If it’s from a company, open its app or type its website yourself.","If someone you know sent it, call to confirm.","Unsure? Treat it as a scam until proven otherwise."]:["Don’t tap links or call numbers in it.","Contact the sender through a trusted channel."]);
 $("act").innerHTML=(a.otp?["Only use the code where you just requested it.","Never read it out or reply with it."]:acts.concat(a.lv==="none"?[]:COM)).map(function(x){return"<li>"+esc(x)+"</li>"}).join("");
 LASTTX=tx;$("sh").textContent="Share Scam Check";$("aio").hidden=true;$("ai").hidden=!AIU;$("res").hidden=false;$("res").scrollIntoView({block:"start"});$("vt").focus({preventScroll:true});
 HI.unshift({t:tx.replace(/\s+/g," ").slice(0,48)+(tx.length>48?"…":""),s:a.pct,c:cl});HI=HI.slice(0,6);store("sc_h",HI);drawH();
}
function drawH(){$("hc").hidden=!HI.length;$("hs").innerHTML=HI.map(function(h){return"<li><span class=\"dot c-"+h.c+"\"></span>"+esc(h.t)+" <span class=sm>"+h.s+"/100</span></li>"}).join("")}
$("go").onclick=function(){var t=$("t").value.trim();if(!t){$("t").focus();return}show(analyze(t),t)};
$("clr").onclick=$("again").onclick=function(){$("t").value="";$("res").hidden=true;$("t").focus()};
$("hx").onclick=function(){HI=[];store("sc_h",HI);drawH()};
$("pb").onclick=function(){try{navigator.clipboard.readText().then(function(x){if(x){$("t").value=x;$("go").click()}}).catch(function(){$("t").focus()})}catch(e){$("t").focus()}};
var EXS=["USPS: Your package could not be delivered. Confirm your address and pay a $1.99 fee within 12 hours: http://usps-redelivery.top/confirm","Hi Mom, I lost my phone. This is my new number. Can you send $400 for a bill today? Don’t call yet.","Apple ID: unusual sign-in detected. Your account will be locked. Verify now: apple-id-support.click/verify"],ei=0;
$("ex").onclick=function(){$("t").value=EXS[ei++%EXS.length];$("go").click()};
$("sh").onclick=function(){var s="I check suspicious messages with Scam Check before I tap anything.",u=location.href.split("#")[0];
 if(navigator.share)navigator.share({title:"Scam Check",text:s,url:u}).catch(function(){});
 else if(navigator.clipboard)navigator.clipboard.writeText(s+" "+u).then(function(){$("sh").textContent="Link copied"}).catch(function(){})};
var Q=[
{t:"USPS: Your package could not be delivered. Confirm your address and pay a $1.99 fee at usps-redelivery.top within 12 hours.",s:1,y:"Scam. USPS doesn’t text fee links, the address isn’t usps.com, and the deadline is a pressure tactic."},
{t:"Your Chase verification code is 482913. Don’t share this code with anyone. If you didn’t request it, call us.",s:0,y:"Real, if you just tried to log in. It asks you to do nothing. If you didn’t request it, change your password."},
{t:"Hi Mom, I lost my phone and this is my new number. Can you send $400 for a bill today? Don’t call yet.",s:1,y:"Scam. A new number, urgent money, and “don’t call” is the classic family impersonation. Call the old number."},
{t:"Reminder: your dentist appointment is tomorrow at 3:00 PM. Reply C to confirm or call the office to reschedule.",s:0,y:"Likely real. It’s expected, with no link or payment, and matches an appointment you made."},
{t:"Unusual sign-in to your Apple ID. Your account will be locked. Verify now: apple-id-support.click/verify",s:1,y:"Scam. The link ends in .click, not apple.com, and it threatens a lockout to rush you."},
{t:"You have an unpaid toll balance of $6.40. Pay now to avoid a late fee: tollpay-center.xyz",s:1,y:"Scam. Toll texts like this are widespread. Check your toll account on the official site instead."},
{t:"Your Amazon order has shipped. Track it in the Amazon app under Your Orders.",s:0,y:"Likely real. It has no link and points you to the app, where you can verify it yourself."},
{t:"Congratulations! You’ve won a $500 gift card. Claim within 24 hours and pay $3 shipping.",s:1,y:"Scam. You can’t win a contest you didn’t enter, and the small fee is how they get your card."}];
function dk(d){return d.getFullYear()+"-"+(d.getMonth()+1)+"-"+d.getDate()}
var now=new Date(),today=dk(now),yest=dk(new Date(now.getTime()-864e5)),qi=Math.floor(Date.UTC(now.getFullYear(),now.getMonth(),now.getDate())/864e5)%Q.length,S=store("sc_quiz")||{streak:0,total:0,last:"",res:null};
function drawQ(){$("qt").textContent=Q[qi].t;$("st").textContent=S.streak;$("sc").textContent=S.total;
 if(S.last===today){$("qb").hidden=true;$("qr").hidden=false;$("qr").textContent=(S.res?"Correct. ":"Not quite. ")+Q[qi].y+" Come back tomorrow for a new one."}}
$("qb").onclick=function(e){var b=e.target.closest("button");if(!b||S.last===today)return;var ok=+b.dataset.a===Q[qi].s;
 S.streak=S.last===yest?S.streak+1:1;if(ok)S.total++;S.last=today;S.res=ok;store("sc_quiz",S);drawQ()};

var AIL={likely_scam:["Likely a scam","bad"],suspicious:["Suspicious","wn"],probably_legitimate:["Probably legitimate","ok"],unclear:["Unclear","wn"]};
if(AIU){try{$("ainote").textContent="Optional. This sends the message you pasted to "+new URL(AIU).hostname+" so Claude, an AI, can read it. Don’t send messages that contain passwords or card numbers. The on-device result above does not change."}catch(e){AIU=""}}
$("aib").onclick=function(){
 var b=$("aib"),o=$("aio"),ctl=new AbortController(),to=setTimeout(function(){ctl.abort()},25000);
 b.disabled=true;b.textContent="Asking…";o.hidden=true;o.textContent="";
 fetch(AIU,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({text:LASTTX.slice(0,4000)}),signal:ctl.signal,credentials:"omit"})
 .then(function(r){if(!r.ok)throw new Error("status");return r.json()})
 .then(function(d){var L=AIL[d&&d.verdict];if(!L||typeof d.summary!=="string"||!Array.isArray(d.flags))throw new Error("shape");
  var h=document.createElement("div"),t=document.createElement("b"),p=document.createElement("p"),u=document.createElement("ul"),n=document.createElement("p");
  h.className="aibox c-"+L[1];t.textContent="AI view: "+L[0];p.textContent=d.summary.slice(0,600);
  d.flags.slice(0,6).forEach(function(f){var li=document.createElement("li");li.textContent=String(f).slice(0,200);u.appendChild(li)});
  n.className="sm";n.textContent="AI can be wrong. Treat this as a second opinion, not proof.";h.append(t,p,u,n);o.append(h)})
 .catch(function(){o.textContent="The AI check isn’t available right now. The on-device result above still applies."})
 .finally(function(){clearTimeout(to);o.hidden=false;b.disabled=false;b.textContent="Ask AI for a second opinion"});
};
drawQ();drawH();
