const http=require('http'),fs=require('fs'),path=require('path');
const {WebSocketServer}=require('ws'),geoip=require('geoip-lite');
const PAGE=path.join(__dirname,'index.html');
const reports=new Map();               // ip -> Set of reporter ips
const BAN_AFTER=3;
let waiting=[];

const ipOf=r=>(r.headers['cf-connecting-ip']||(r.headers['x-forwarded-for']||'').split(',').pop()||r.socket.remoteAddress||'').trim().replace('::ffff:','');
const isIraq=ip=>process.env.ALLOW_ALL==='1'||geoip.lookup(ip)?.country==='IQ';
const banned=ip=>(reports.get(ip)?.size||0)>=BAN_AFTER;

const server=http.createServer((req,res)=>{
  const ip=ipOf(req);
  res.setHeader('Content-Type','text/html; charset=utf-8');
  if(!isIraq(ip)){res.writeHead(403);return res.end('<h2 dir="rtl">الموقع متاح من داخل العراق فقط. إذا شغال VPN طفيه.</h2>');}
  fs.createReadStream(PAGE).pipe(res);
});

const wss=new WebSocketServer({server,maxPayload:4096,verifyClient:i=>{const ip=ipOf(i.req);return isIraq(ip)&&!banned(ip);}});
const send=(c,o)=>c&&c.readyState===1&&c.send(JSON.stringify(o));
const online=()=>wss.clients.forEach(c=>send(c,{type:'online',n:wss.clients.size}));

function leave(c){
  waiting=waiting.filter(x=>x!==c);
  const p=c.partner;
  if(p){c.partner=null;p.partner=null;send(p,{type:'left'});}
}
function find(c){
  leave(c);
  const j=waiting.findIndex(x=>!c.blocked.has(x.ip)&&!x.blocked.has(c.ip));
  if(j<0){waiting.push(c);return send(c,{type:'waiting'});}
  const p=waiting.splice(j,1)[0];
  c.partner=p;p.partner=c;
  send(c,{type:'matched'});send(p,{type:'matched'});
}

wss.on('connection',(c,req)=>{
  c.ip=ipOf(req);c.blocked=new Set();c.times=[];c.alive=true;
  c.on('pong',()=>c.alive=true);
  c.on('error',()=>{});
  c.on('message',raw=>{
    let m;try{m=JSON.parse(raw);}catch{return;}
    const now=Date.now();
    c.times=c.times.filter(t=>now-t<5000);
    if(c.times.length>=15)return;
    c.times.push(now);
    if(!m)return;
    if(m.type==='find')find(c);
    else if(m.type==='stop')leave(c);
    else if(m.type==='typing')send(c.partner,{type:'typing'});
    else if(m.type==='msg'&&typeof m.text==='string'&&m.text.trim())send(c.partner,{type:'msg',text:m.text.slice(0,500)});
    else if(m.type==='report'&&c.partner){
      const bad=c.partner;
      if(!reports.has(bad.ip))reports.set(bad.ip,new Set());
      reports.get(bad.ip).add(c.ip);
      c.blocked.add(bad.ip);
      find(c);
      if(banned(bad.ip))bad.close();
    }
  });
  c.on('close',()=>{leave(c);online();});
  online();
});

setInterval(()=>wss.clients.forEach(c=>{if(!c.alive)return c.terminate();c.alive=false;c.ping();}),30000);
setInterval(()=>reports.clear(),24*3600*1000);
server.listen(process.env.PORT||3000,()=>console.log('running'));
