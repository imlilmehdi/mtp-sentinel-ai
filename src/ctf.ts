// Deterministic CTF practice solver helpers (authorized challenges only).
const FLAG = /[A-Za-z][A-Za-z0-9_]{1,20}\{[^\s{}]{2,120}\}/g;
const printable = (s: string) => s.length > 0 && [...s].every(c => { const n=c.charCodeAt(0); return n===10||n===13||n===9||(n>=32&&n<127); });
function b64d(s:string){ try{ const t=s.replace(/-/g,'+').replace(/_/g,'/'); const pad=t+'='.repeat((4-t.length%4)%4); const bin=atob(pad); return printable(bin)?bin:null; }catch{return null;} }
function hexd(s:string){ if(!/^[0-9a-fA-F]+$/.test(s)||s.length%2)return null; let o=''; for(let i=0;i<s.length;i+=2)o+=String.fromCharCode(parseInt(s.slice(i,i+2),16)); return printable(o)?o:null; }
function rot(s:string,n:number){return s.replace(/[a-z]/gi,c=>{const b=c<='Z'?65:97;return String.fromCharCode((c.charCodeAt(0)-b+n)%26+b);});}
function xorHex(s:string){ if(!/^[0-9a-fA-F]+$/.test(s)||s.length%2)return null; const bytes=[]; for(let i=0;i<s.length;i+=2)bytes.push(parseInt(s.slice(i,i+2),16));
 let best:{text:string;key:number;score:number}|null=null;
 for(let k=1;k<256;k++){const o=bytes.map(b=>String.fromCharCode(b^k)).join(''); FLAG.lastIndex=0; const m=o.match(FLAG); if(!m)continue;
  let score=0; if(/^(MTP|picoCTF|flag|HTB|CTF)\{/.test(m[0]))score+=10; if(printable(o))score+=5; if(/^[A-Za-z]+\{[a-z0-9_!.-]+\}$/.test(m[0]))score+=5;
  if(!best||score>best.score)best={text:o,key:k,score}; }
 return best; }
export interface CtfHit{flag:string;method:string}
export function solveCtf(text:string):CtfHit[] {
  const hits:CtfHit[]=[]; const seen=new Set<string>();
  const add=(t:string|null,method:string)=>{ if(!t)return; for(const f of t.match(FLAG)||[]){ if(!seen.has(f)){seen.add(f);hits.push({flag:f,method});} } };
  // direct flag only if not merely in prompt template MTP{...}
  const tokens=text.match(/[^\s'\"]{8,}/g)||[];
  for(const tok of tokens){
    let cur: (string|null)[]=[tok];
    for(let depth=0;depth<3;depth++){
      const next:(string|null)[]=[];
      for(const c of cur){ if(!c)continue;
        const b=b64d(c); if(b){add(b,'Base64 decode'+(depth?' ×'+(depth+1):'')); next.push(b);}
        const h=hexd(c); if(h){add(h,'Hex decode'); next.push(h); for(let n=1;n<26;n++)add(rot(h,n),`Hex decode + ROT${n}`);}
        for(let n=1;n<26;n++)add(rot(c,n),`ROT${n}/Caesar shift ${n}`);
        const x=xorHex(c); if(x)add(x.text,`XOR تک‌بایتی با کلید 0x${x.key.toString(16)}`);
        // reverse-xor printable strings (reverse engineering samples)
        for(let k=1;k<32;k++){const o=[...c].map(ch=>String.fromCharCode(ch.charCodeAt(0)^k)).join(''); if(printable(o))add(o,`XOR رشته با کلید ${k}`);}
      }
      cur=next; if(!cur.length)break;
    }
  }
  // JWT decode
  for(const jwt of text.match(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g)||[]){
    const [h,p]=jwt.split('.'); const hd=b64d(h), pd=b64d(p);
    if(hd&&pd) hits.push({flag:`JWT header=${hd} payload=${pd}`,method:'JWT decode — اگر alg=none باشد، payload را با admin=true بازنویسی و امضا را خالی بگذار'});
  }
  if(/select[\s\S]*where/i.test(text)) hits.push({flag:"payload: ' OR '1'='1' -- ",method:'SQL injection login bypass (چالش تمرینی مجاز)'});
  const hi=hashIdentify(text); if(hi) hits.push({flag:hi,method:'شناسایی نوع هش از طول'});
  const score=(h:CtfHit)=>{const f=h.flag;let sc=0;if(/^(MTP|picoCTF|flag|HTB|CTF)\{/.test(f))sc+=10;const inner=f.slice(f.indexOf('{')+1,-1);if(/^[a-z0-9_!.-]+$/.test(inner))sc+=5;if(/[aeiou]/.test(inner))sc+=2;if(inner.includes('_'))sc+=2;if(/JWT|payload|MD5|SHA/.test(f))sc+=8;if(/XOR|Base64|Hex decode$/.test(h.method))sc+=3;return sc;};
  return hits.sort((a,b)=>score(b)-score(a)).filter(h=>score(h)>=7).slice(0,10);
}
export function hashIdentify(text:string):string|null{
  const m=text.match(/\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b/); if(!m)return null;
  const len=m[0].length; return len===32?'MD5 (32 hex)':len===40?'SHA-1 (40 hex)':'SHA-256 (64 hex)';
}
export const isCtf = (t:string)=>/ctf|فلگ|flag|decode|رمزگشایی|چالش/i.test(t);
