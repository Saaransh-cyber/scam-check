/* Scam Check detection engine. Runs entirely in the browser. No network calls. */
var TL="com|net|org|info|biz|io|co|uk|gov|edu|app|dev|ly|xyz|top|click|work|support|help|live|icu|vip|cfd|sbs|buzz|rest|shop|online|site|link|cc|tk|ml|ga|cf|gq|ru|cn|zip|mov|stream|loan",
RT=/^(xyz|top|click|work|support|help|live|icu|vip|cfd|sbs|buzz|rest|shop|online|site|link|cc|tk|ml|ga|cf|gq|zip|mov|stream|loan)$/,
SH=/^(bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|cutt\.ly|rb\.gy|shorturl\.at|tiny\.cc|rebrand\.ly|t\.ly|s\.id|bl\.ink)$/,
BR={paypal:["paypal.com"],amazon:["amazon.com","amazon.co.uk","amazon.ca","amzn.to"],apple:["apple.com","icloud.com"],microsoft:["microsoft.com","live.com","office.com","outlook.com","microsoftonline.com"],google:["google.com","gmail.com","youtube.com"],netflix:["netflix.com"],usps:["usps.com"],ups:["ups.com"],fedex:["fedex.com"],dhl:["dhl.com"],chase:["chase.com","jpmorgan.com"],wellsfargo:["wellsfargo.com"],bankofamerica:["bankofamerica.com"],capitalone:["capitalone.com"],citibank:["citi.com","citibank.com"],facebook:["facebook.com","fb.com","meta.com"],instagram:["instagram.com"],whatsapp:["whatsapp.com"],venmo:["venmo.com"],coinbase:["coinbase.com"],docusign:["docusign.com","docusign.net"],dropbox:["dropbox.com"],walmart:["walmart.com"],verizon:["verizon.com"],att:["att.com"],tmobile:["t-mobile.com"],ebay:["ebay.com"],norton:["norton.com"],mcafee:["mcafee.com"],irs:["irs.gov"],ssa:["ssa.gov"]},
BRE={},BM={},AF="(?:id|secure|login|verify|account|pay|support|help|service|care|alert|update|safe)?",PF="(?:secure|login|verify|account|my|safe|support|help|online|app|update|service)?";
Object.keys(BR).forEach(function(n){BRE[n]=new RegExp("^"+PF+n+AF+"$");BM[n]=new RegExp("\\b"+(n.length>4?n.split("").join("[\\s-]?"):n)+"\\b","i")});
function lev(a,b){var m=[],i,j;for(i=0;i<=a.length;i++)m[i]=[i];for(j=1;j<=b.length;j++)m[0][j]=j;for(i=1;i<=a.length;i++)for(j=1;j<=b.length;j++)m[i][j]=Math.min(m[i-1][j]+1,m[i][j-1]+1,m[i-1][j-1]+(a[i-1]===b[j-1]?0:1));return m[a.length][b.length]}
function reg(h){var p=h.split(".");if(p.length<=2)return h;var s=p.slice(-2).join(".");return /^(co|com|org|net|gov|ac)\.[a-z]{2}$/.test(s)?p.slice(-3).join("."):s}
function cap(n){return n.charAt(0).toUpperCase()+n.slice(1)}
function lk(raw){
 var s=raw.replace(/[).,;:!?'"’”\]]+$/,""),h=s.replace(/^https?:\/\//i,"").replace(/^www\./i,""),
 au=h.split(/[\/?#]/)[0],at=au.lastIndexOf("@"),hp=au.slice(at+1),host=hp.replace(/:\d+$/,"").toLowerCase(),
 L=host.split("."),rd=reg(host),F=[],o=null,b=null,lab=rd.split(".")[0],tk=host.split(/[.-]/),
 ln=lab.replace(/-/g,"").replace(/0/g,"o").replace(/1/g,"l").replace(/3/g,"e").replace(/5/g,"s").replace(/rn/g,"m").replace(/vv/g,"w");
 Object.keys(BR).forEach(function(n){if(BR[n].indexOf(rd)>-1)o=n});
 if(/\.gov$/.test(rd))o=o||"gov";
 if(!o)Object.keys(BR).some(function(n){if(tk.some(function(t){return BRE[n].test(t)})||(n.length>4&&lab!==n&&lev(ln,n)<=(n.length>5?1:0))){b=n;return 1}});
 if(/^\d{1,3}(\.\d{1,3}){3}$/.test(host))F.push(["Link goes to a number, not a website",.85,1]);
 if(at>0&&/\./.test(au.slice(0,at)))F.push(["Hides the real destination with “@”",.85,1]);
 if(b)F.push(["Looks like a fake "+cap(b)+" site",.85,1]);
 if(/xn--/.test(host))F.push(["Look-alike characters in the address",.5]);
 if(SH.test(host))F.push(["Shortened link hides the destination",.3]);
 if(RT.test(L[L.length-1]))F.push(["Risky address ending (."+L[L.length-1]+")",.3]);
 if(L.length>4||(host.match(/-/g)||[]).length>2)F.push(["Unusually complex address",.15]);
 if(/^http:/i.test(s))F.push(["Not a secure (https) link",.1]);
 if(/:\d+$/.test(hp)&&!/:(80|443)$/.test(hp))F.push(["Unusual port number",.2]);
 var bad=F.some(function(f){return f[2]});
 return{raw:s,rd:rd,F:F,o:o,b:b,lv:bad?"bad":F.length?"warn":o?"ok":"unk"};
}
function r(i,l,p,y,re,o){o=o||{};return{i:i,l:l,p:p,y:y,re:re,c:o.c,n:o.n,k:o.k}}
var R=[
r("urg","Pressure to act fast",.2,"Scammers rush you so you can’t think or check.",/\b(urgent(ly)?|immediately|act now|right away|final notice|last (warning|chance)|within \d+ ?(hours?|hrs?|minutes?|mins?)|expires? (today|soon|in \d+)|verify (now|immediately)|avoid (a )?(fee|penalty|suspension|arrest|closure))\b/gi),
r("act","Account problem claim",.3,"Fake “your account is locked” alerts are the most common phishing hook.",/\b(account|card|access|profile) (will be|has been|was|is|got) (locked|suspended|closed|limited|restricted|frozen|compromised|disabled|deactivated)|(unusual|suspicious|unauthorized|unrecognized) (sign[- ]?in|log[- ]?in|activity|transaction|charge|attempt)|confirm your (identity|account|details|information)|update your (payment|billing|account|information|details)/gi,{c:"account"}),
r("mon","Asks for payment that’s hard to trace",.4,"Wire apps, crypto, and money-transfer services are how scammers get paid.",/\b(send|pay|paid|transfer|deposit|wire|buy|invest|payment (in|via|by|with|through))\b[^.\n]{0,35}\b(western union|moneygram|bitcoin|btc|usdt|crypto(currency)?|zelle|cash ?app|venmo|wire transfer)\b|\b(western union|moneygram|bitcoin atm)\b/gi,{n:1}),
r("gift","Asks for gift cards",.85,"No real company or agency takes payment in gift cards. Only scammers do.",/\b(buy|purchase|get|send|pay (with|in|using)|scratch)\b[^.\n]{0,40}\bgift ?cards?\b|\bgift ?cards?\b[^.\n]{0,30}\b(codes?|numbers?|pins?|photos?|back of)\b/gi,{k:1,n:1}),
r("snd","Asks you to send money",.35,"Surprise requests for cash by text are a red flag.",/\bsend (me |us |him |her )?(a |some )?\$\s?\d[\d,]*/gi,{n:1}),
r("fee","Surprise fee or payment",.3,"Small “fees” to release a package or prize are how they take your card details.",/\b(processing|shipping|customs|redelivery|release|handling|admin(istrative)?) fee\b|\$\d[\d,.]* (fee|to (release|claim|receive))|\bpay (a |the )?(small )?(\$\d[\d,.]* )?(fee|fine)\b/gi),
r("cod","Asks for a code, PIN, or password",.45,"Real companies never ask you to send or read back a code.",/\b(send|share|read|give|tell|provide|forward|confirm|enter|reply with)\s+(me |us |them |it )?(the |your |that )?(\d{4,8} )?(verification |security |one[- ]time |login |sms )?(code|pin|password|otp|passcode)\b/gi,{n:1,c:"account"}),
r("sen","Asks for highly sensitive details",.5,"Never share these by text, email, or with a caller.",/\b(social security (number)?|ssn|card number|cvv|routing number|account number|login details|bank details)\b/gi,{n:1}),
r("sed","Asks for a wallet recovery phrase",.9,"Anyone with your recovery phrase can empty your wallet. No real service asks.",/\b(seed|recovery|secret) phrase\b|\bprivate key\b/gi,{k:1,n:1}),
r("rem","Asks you to install remote-access software",.8,"Remote access lets scammers see and control your device and accounts.",/\b(anydesk|teamviewer|ultraviewer|quick ?support|remote (access|desktop|session|support))\b/gi,{k:1,n:1,c:"tech"}),
r("prz","Prize, refund, or windfall",.3,"You can’t win a contest you didn’t enter.",/\b(you[’']ve (won|been selected|been chosen)|you have (won|been selected|been chosen)|congratulations|you[’']re a winner|claim your (prize|reward|gift|refund)|free (iphone|gift|ps5|laptop)|unclaimed|inheritance|lottery|sweepstakes|refund of \$)/gi,{c:"prize"}),
r("thr","Threat of arrest or penalty",.3,"Scammers use fear. Real agencies don’t threaten you by text.",/\b(arrest(ed)?|warrant|legal action|lawsuit|prosecut\w+|deport\w*|suspend your (license|social)|unpaid (taxes|fines?|tolls?)|police (will|are)|irs (will|has))\b/gi,{c:"gov"}),
r("gov","Claims to be a government agency",.2,"Check any agency through its real .gov website, not a message.",/\b(irs|ssa|medicare|fbi|customs and border|dmv|department of (justice|treasury|motor vehicles)|(tax|stimulus) refund|social security administration)\b/gi,{c:"gov"}),
r("del","Delivery or toll notice problem",.25,"Fake package and toll texts are everywhere right now.",/\b(unpaid toll|toll (balance|notice|violation|invoice)|failed (delivery|attempt)|missed delivery|undeliverable|redeliver\w*|package (could not|couldn[’']t|is (held|on hold))|delivery attempt|(address|zip code) (issue|is incomplete|is incorrect|invalid)|confirm your address)\b/gi,{c:"delivery"}),
r("fam","“New number” family story",.3,"A classic: a “relative” on a new number who needs help fast.",/\b((my )?(new|temporary) (phone )?number|(lost|broke|dropped|cracked) my phone|my phone (is |was )?(broken|dead|stolen|lost))\b/gi,{c:"family"}),
r("sec","Asks you to keep it secret or not call",.3,"Secrecy stops you from checking with someone you trust.",/\b(don[’']?t (tell|call|text)|keep (this )?(a )?(secret|between us|confidential)|do not (share|discuss) this)\b/gi),
r("inv","Investment that’s too good to be true",.4,"Guaranteed or huge returns don’t exist.",/\b(guaranteed (returns?|profit)|double your|risk[- ]free|passive income|insider tip|trading (platform|signals|bot)|crypto (invest\w*|mining|trading)|(staking|mining) pool|\d{2,}% (daily|weekly|monthly|return))\b/gi,{c:"invest"}),
r("job","Too-good-to-be-true job offer",.4,"Real employers don’t recruit by random text or ask you to chat on WhatsApp.",/\b(work from home|part[- ]time job|no experience (needed|required)|we found your (resume|profile)|hiring (now|immediately)|daily (commission|pay)|(apply|chat|text us|message us) (via|on|through) (whatsapp|telegram)|earn \$?\d+[^.\n]{0,15}(per|a|\/) ?(day|hour|week))\b/gi,{c:"job"}),
r("rom","Wrong-number or stranger approach",.35,"Scammers open with a friendly “wrong number,” build trust, then ask for money.",/\b(wrong number|did i (text|message) the right|(let[’']s|can we) (move|chat|talk) (on|to) (whatsapp|telegram|signal)|i[’']m (a )?(widow|widower|deployed|stranded)|can[’']t access my (funds|account))\b/gi,{c:"romance"}),
r("lnk","Pushes you to tap or scan",.12,"Messages built around one tap are designed to skip your thinking.",/\b(click|tap|follow|open|visit|scan)\s+(the |this |below |on |here |our )?(link|button|here|qr( code)?)\b|\blink (below|here)\b/gi),
r("gre","Generic greeting",.12,"Real companies usually use your name.",/\b(dear (customer|user|client|member|sir|madam|account holder|beneficiary|friend)|valued customer)\b/gi),
r("hid","Hidden or look-alike characters",.4,"Invisible or foreign-alphabet characters are used to sneak past filters and imitate real words.",/[\u200b-\u200f\u2060\ufeff]|(^|\s)(?=\S*[A-Za-z])(?=\S*[\u0370-\u03ff\u0400-\u04ff])\S+/g)
];
function esc(s){return s.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;")}
function analyze(tx){
 tx=String(tx==null?"":tx).slice(0,10000);
 var H=[],G=[],K=[],hit={},m,ure=new RegExp("(?:https?:\\/\\/|www\\.)[^\\s<>\"]+|\\b(?:[a-z0-9-]+\\.)+(?:"+TL+")\\b(?:\\/[^\\s<>\"]*)?","gi");
 while((m=ure.exec(tx))){if(tx.charAt(m.index-1)==="@")continue;var l=lk(m[0]);K.push(l);G.push([m.index,m.index+m[0].length,l.lv==="bad"?"b":"l"]);l.F.forEach(function(f){H.push({l:f[0],y:"See the link details below.",p:f[1],k:f[2]})})}
 R.forEach(function(ru){var re=ru.re,f=0;re.lastIndex=0;
  while((m=re.exec(tx))){if(!m[0]){re.lastIndex++;continue}
   if(ru.n&&/\b(don[’']?t|do not|never|won[’']?t|will not|not)\b[^.!?]*$/i.test(tx.slice(Math.max(0,m.index-30),m.index)))continue;
   f=1;G.push([m.index,m.index+m[0].length,""])}
  if(f){hit[ru.i]=1;H.push({l:ru.l,y:ru.y,p:ru.p,k:ru.k,c:ru.c})}});
 var ph=/(\+?1[\s.-]?)?\(?\b\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/.test(tx);
 if(hit.urg&&(K.length||ph||hit.cod||hit.fee||hit.mon||hit.snd))H.push({l:"Pressure plus a request",y:"Rushing you while asking you to click, pay, or call is the core scam pattern.",p:.3});
 if(hit.fam&&(hit.snd||hit.mon||hit.gift))H.push({l:"Family story plus a money request",y:"Money requests from a “relative” on a new number are almost always scams.",p:.5,c:"family"});
 if(ph&&/\b(call|dial|contact)\b/i.test(tx)&&/(renew|charged|invoice|order|virus|infected|malware|hacked|refund|subscription|locked|support)/i.test(tx))H.push({l:"Asks you to call a number about a charge or problem",y:"“Call to cancel” invoices and virus alerts connect you to scammers.",p:.55,c:"tech"});
 if(K.length&&(H.length||K.some(function(x){return x.F.length}))){var off={};K.forEach(function(x){if(x.o)off[x.o]=1});
  Object.keys(BR).some(function(n){if(BM[n].test(tx)&&!off[n]&&!K.some(function(x){return x.b===n})){H.push({l:"Names "+cap(n)+" but links elsewhere",y:"The message claims to be from "+cap(n)+", but no link goes to its real website.",p:.45,c:"account"});return 1}})}
 var seen={},U=[],pr=1,crit=0,cs={},ty="",mx=0;
 H.forEach(function(h){if(seen[h.l])return;seen[h.l]=1;U.push(h);pr*=1-h.p;if(h.k)crit=1;if(h.c)cs[h.c]=(cs[h.c]||0)+h.p});
 pr=1-pr;if(crit)pr=Math.max(pr,.8);
 if(K.length&&!crit&&K.every(function(x){return x.lv==="ok"}))pr*=.5;
 var pct=Math.min(99,Math.round(pr*100)),lv=pct>=65?"high":pct>=35?"med":pct>=15?"low":"none";
 for(var c in cs)if(cs[c]>mx){mx=cs[c];ty=c}
 if(!ty&&pct>=35)ty=K.some(function(x){return x.lv==="bad"})?"phish":"gen";
 var otp=!K.length&&pct<30&&tx.length<220&&/\b\d{4,8}\b/.test(tx)&&/\b(code|otp|passcode)\b/i.test(tx);
 U.sort(function(a,b){return b.p-a.p});
 G.sort(function(a,b){return a[0]-b[0]});var M=[];
 G.forEach(function(x){var q=M[M.length-1];if(q&&x[0]<q[1]){q[1]=Math.max(q[1],x[1]);if(x[2]==="b")q[2]="b"}else M.push(x.slice())});
 var o="",p=0;M.forEach(function(x){o+=esc(tx.slice(p,x[0]))+"<mark"+(x[2]?" class=\""+x[2]+"\"":"")+">"+esc(tx.slice(x[0],x[1]))+"</mark>";p=x[1]});
 return{pct:pct,lv:lv,ty:ty,U:U,K:K,html:o+esc(tx.slice(p)),otp:otp};
}
