"""Fixed Node entry points for the pinned guest. Never interpolate request text as code."""
import json

COMMIT = "7d842fb85a0275a4a8e4d7e040d2625abbf7f084"
MAIN = "07c0ea01f116f161c166d38819de40526ac0a7c95ac1e4f5f828154d8b7b6364"
TRAINING = b"Workbench training\nReview ready\n"

PIPE = r"""
const s=require('net').connect(3435,'127.0.0.1');
s.on('error',()=>process.exit(1)); s.on('close',()=>process.exit(0));
process.stdin.pipe(s).pipe(process.stdout);
"""

READ = r"""
const fs=require('fs'), dir='/tmp/exercise', path=dir+'/training.txt';
if(!fs.lstatSync(dir).isDirectory() || JSON.stringify(fs.readdirSync(dir))!=='["training.txt"]') process.exit(1);
const fd=fs.openSync(path,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
const a=fs.fstatSync(fd);
if(!a.isFile() || a.nlink!==1 || a.size>192 || a.size<1 || a.mode&0o111) process.exit(1);
const b=Buffer.alloc(193), n=fs.readSync(fd,b,0,193,0), c=fs.fstatSync(fd);
if(n!==a.size || c.size!==n || c.ctimeMs!==a.ctimeMs || c.nlink!==1) process.exit(1);
process.stdout.write(b.subarray(0,n).toString('hex'));
"""

# Register synchronously before the pinned main module is evaluated. Reject
# unexpected signatures. In particular no extension, terminal, request, task,
# profile management, arbitrary path or descriptor channel passes through.
GUARD = r"""
import {registerHooks} from 'node:module';
import {createHash} from 'node:crypto';
import {Socket} from 'node:net';
const deny=()=>{throw Error('Unsupported in this exercise')};
if (!process.permission || ['child','worker','addons','wasi'].some(x=>process.permission.has(x))) deny();
Object.defineProperty(Socket.prototype,'connect',{value:deny,writable:false,configurable:false});
const guarded=new WeakSet();
function exercise(u,path='/tmp/exercise/training.txt') {
  return u && u.path===path &&
    (u.scheme==='vscode-remote'||u.scheme==='file') && !u.query && !u.fragment;
}
// Do not forward a client's cached URI, fsPath, authority or options.
const file=()=>({$mid:1,scheme:'vscode-remote',authority:process.env.IDE_HOST,path:'/tmp/exercise/training.txt'});
function guard(name,channel) {
  if (guarded.has(channel)) return channel;
  const fs=name==='remoteFilesystem', env=name==='remoteextensionsenvironment';
  const proxy={
    async call(ctx,action,args) {
      // Report this exercise's empty extension set without calling gallery
      // or install services, even when the client asks for built-ins.
      if(name==='extensions' && action==='getInstalled') return [];
      if(name==='extensions' && action==='getExtensionsControlManifest')
        return {malicious:[],deprecated:{},search:[]};
      if(name==='remoteExtensionsScanner' && action==='scanExtensions') return [];
      if(name==='remoteExtensionsScanner' && action==='whenExtensionsReady') return {failed:[]};
      if(name==='extensionGalleryManifest' && action==='setExtensionGalleryManifest') return;
      if(name==='mcpManagement' && action==='getInstalled') return [];
      if(name==='mcpGalleryManifest' && action==='setMcpGalleryManifest') return;
      if(name==='NativeMcpDiscoveryHelper' && action==='load') return;
      if(name==='telemetry' && action==='ping') return;
      if(env && ['getEnvironmentData','getExtensionHostExitInfo'].includes(action))
        return channel.call(ctx,action,args);
      if(fs && Array.isArray(args)) {
        if(exercise(args[0],'/tmp/exercise') || exercise(args[0],'/tmp/exercise/')) {
          if(action==='stat') return {type:2,ctime:1,mtime:1,size:0};
          if(action==='realpath') return '/tmp/exercise';
          if(action==='readdir') return [['training.txt',1]];
        }
        if(['stat','realpath','readFile'].includes(action)) {
          if(exercise(args[0])) return channel.call(ctx,action,[file()]);
          throw Object.assign(Error('Outside training'),{name:'EntryNotFound (FileSystemError)'});
        }
        if(action==='writeFile' && exercise(args[0]) && args[1]?.byteLength<=192)
          return channel.call(ctx,action,[file(),args[1],{create:false,overwrite:true,unlock:false,atomic:false}]);
        if(action==='watch' || action==='unwatch') return;
      }
      deny();
    },
    listen(ctx,event,args) {
      if(fs && event==='readFileStream') {
        if(exercise(args?.[0])) return channel.listen(ctx,event,[file(),{}]);
        return listener=>{queueMicrotask(()=>listener('end'));return {dispose(){}}};
      }
      return ()=>({dispose(){}});
    }
  };
  guarded.add(proxy);
  return Object.freeze(proxy);
}
Object.defineProperty(globalThis,'__workbenchChannel',{value:guard});
registerHooks({load(url,ctx,next) {
  const result=next(url,ctx);
  if(url!=='file:///home/.openvscode-server/out/server-main.js') return result;
  let code=Buffer.from(result.source).toString('utf8');
  if(createHash('sha256').update(code).digest('hex')!=='__MAIN__') deny();
  for(const method of [
    'registerChannel(e,t){this.b.set(e,t),setTimeout(()=>this.w(e),0)}',
    'registerChannel(e,t){this.a.set(e,t);for(const s of this.f)s.channelServer.registerChannel(e,t)}'
  ]) {
    if(code.split(method).length!==2) deny();
    code=code.replace(method,method.replace('{','{t=globalThis.__workbenchChannel(e,t);'));
  }
  process.stdout.write('guarded\n');
  return {...result,source:code};
}});
""".replace("__MAIN__", MAIN)

_SUPERVISOR = r"""
const fs=require('fs'), http=require('http'), net=require('net'), crypto=require('crypto');
const root='/home/.openvscode-server', dir='/tmp/exercise', path=dir+'/training.txt';
const base='/stable-__COMMIT__', target='/?folder='+dir;
const stop=()=>process.exit(1), fresh=()=>crypto.randomBytes(32).toString('hex');
const token=fresh(), session=fresh();
const startup=setTimeout(stop,15000);
process.stdin.on('end',stop).on('error',stop);
let input='';
process.stdin.on('data',x=>{
  input+=x.toString();
  if(input.length>512) stop();
  if(input.endsWith('\n')) boot(JSON.parse(input));
});
function boot(config){
  const {host,origin,seconds}=config;
  let ticket=config.ticket;
  if(process.version!=='v22.19.0' || process.getuid()!==1000 || process.getgid()!==1000 ||
     !Number.isInteger(seconds) || seconds<1 || seconds>900 || !/^[0-9a-f]{64}$/.test(ticket) ||
     !/^ide-[0-9a-f]{32}\.localhost:[0-9]{1,5}$/.test(host) || !/^http:\/\/127\.0\.0\.1:[0-9]{1,5}$/.test(origin)) stop();
  setTimeout(stop,seconds*1000);
  setTimeout(()=>ticket=null,45000);
  for(const p of ['/tmp/state',dir,'/tmp/empty']) fs.mkdirSync(p,{mode:0o700});
  fs.writeFileSync('/tmp/token',token,{mode:0o400,flag:'wx'});
  fs.writeFileSync(path,'Workbench training\nReview ready\n',{mode:0o600,flag:'wx'});
  fs.writeFileSync('/tmp/guard.mjs',guardSource,{mode:0o400,flag:'wx'});
  const child=require('child_process').spawn(root+'/node',[
    '--permission','--allow-fs-read='+root,'--allow-fs-read=/tmp',
    '--allow-fs-write=/tmp/state','--allow-fs-write='+path,
    '--import','file:///tmp/guard.mjs',root+'/out/server-main.js',
    '--connection-token-file','/tmp/token','--extensions-dir','/tmp/empty',
    '--telemetry-level','off','--host','127.0.0.1','--port','3434'
  ],{stdio:['ignore','pipe','ignore'],env:{HOME:'/tmp/state',LANG:'C.UTF-8',IDE_HOST:host}});
  child.on('exit',stop); child.on('error',stop);
  let guarded=false;
  child.stdout.on('data',d=>{if(d.toString().startsWith('guarded\n')) guarded=true});
  const local='http://'+host, cookie='ide='+session;
  function landing(page) {
    const attr=/(<meta[^>]+id="vscode-workbench-web-configuration"[^>]+data-settings=")([^"]+)(")/;
    const match=page.match(attr);
    if(!match || !page.includes(base+'/static/out/')) throw Error('Unsupported page');
    const data=JSON.parse(match[2].replaceAll('&quot;','"').replaceAll('&amp;','&'));
    if(data.remoteAuthority!==host) throw Error('Unexpected authority');
    data.filesToOpenOrCreate=[{fileUri:{scheme:'vscode-remote',authority:host,path},
      options:{selection:{startLineNumber:2,startColumn:1},pinned:true}}];
    data.configurationDefaults={...data.configurationDefaults,'workbench.startupEditor':'none',
      'extensions.autoUpdate':false,'extensions.autoCheckUpdates':false,'task.allowAutomaticTasks':'off',
      'extensions.ignoreRecommendations':true,'workbench.enableExperiments':false,'editor.links':false,
      'files.hotExit':'off','files.autoSave':'off','workbench.localHistory.enabled':false,
      'telemetry.telemetryLevel':'off','update.mode':'none'};
    const encoded=JSON.stringify(data).replaceAll('&','&amp;').replaceAll('"','&quot;').replaceAll('<','&lt;');
    return page.replace(attr,()=>match[1]+encoded+match[3]);
  }
  function valid(req,upgrade=false){
    return req.headers.host===host && req.headers.cookie?.split('; ').includes(cookie) &&
      (upgrade ? req.headers.origin===local :
        (!req.headers.origin || req.headers.origin===local) &&
        ['same-origin','none'].includes(req.headers['sec-fetch-site']));
  }
  const headers={
    'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff',
    'Cross-Origin-Opener-Policy':'same-origin','Cross-Origin-Resource-Policy':'same-origin',
    'X-Frame-Options':'DENY','Permissions-Policy':'camera=(), microphone=(), geolocation=(), usb=(), serial=()'
  };
  const csp="default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "+
    "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws://"+host+
    "; worker-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
  function get(url,cb){
    const request=http.get({host:'127.0.0.1',port:3434,path:url,agent:false,
      headers:{Host:host,Cookie:'vscode-tkn='+token}},cb);
    request.setTimeout(12000,()=>request.destroy());
    return request;
  }
  const proxy=http.createServer({maxHeaderSize:16384,requestTimeout:15000},(req,res)=>{
    const reject=()=>{res.writeHead(403,headers);res.end()};
    if(req.method==='POST' && req.url==='/start' && req.headers.host===host &&
       req.headers.origin===origin && req.headers['content-type']==='application/x-www-form-urlencoded' &&
       req.headers['content-length']==='71' && ticket){
      let body='';
      req.on('data',d=>body+=d);
      req.on('end',()=>{
        if(!ticket || body!=='ticket='+ticket) return reject();
        ticket=null;
        const flags='; Path=/; SameSite=Strict; Max-Age='+seconds;
        res.writeHead(200,{...headers,'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':csp,
          'Set-Cookie':[cookie+flags+'; HttpOnly','vscode-tkn='+token+flags]});
        res.end('<!doctype html><title>Training workspace</title><script>location.replace("'+target+'")</script>');
      });
      return;
    }
    if(req.method!=='GET' || !valid(req) || req.url.length>1024) return reject();
    if(req.url===base+'/static/out/media/codicon.ttf?5d4d76ab2ce5108968ad644d591a16a6')
      req.url=base+'/static/out/media/codicon.ttf';
    if(req.url!==target){
      if(!req.url.startsWith(base+'/static/') || req.url.includes('..') ||
         !/^\/static\/(out|resources|extensions|node_modules)\/[A-Za-z0-9_@./+-]+\.(js|css|ttf|woff2?|png|svg|json|ico)$/.test(req.url.slice(base.length)))
        return reject();
    }
    if(req.url===target){
      res.writeHead(200,{...headers,'Content-Security-Policy':csp,'Content-Type':'text/html; charset=utf-8'});
      res.end(index);
      return;
    }
    get(req.url,up=>{
      if(up.statusCode!==200){up.resume(); return reject()}
      const type=up.headers['content-type']||'application/octet-stream';
      res.writeHead(200,{...headers,'Content-Security-Policy':csp,'Content-Type':type});
      up.on('error',()=>res.destroy());
      up.pipe(res);
    }).on('error',()=>res.destroy());
  });
  proxy.on('upgrade',(req,socket,head)=>{
    const path=req.url.split('?')[0], params=new URLSearchParams(req.url.split('?')[1]||'');
    const key=req.headers['sec-websocket-key'];
    if(!valid(req,true) || req.method!=='GET' || req.url.length>512 ||
       ![base+'/',base,'/'].includes(path) || !/^[A-Za-z0-9+/]{22}==$/.test(key) ||
       !/^[-a-zA-Z0-9_?=&/.]+$/.test(req.url) || req.url.split('?').length!==2 ||
       !/^[0-9a-f-]{36}$/i.test(params.get('reconnectionToken')) ||
       [...params].some(([k,v])=>params.getAll(k).length!==1 ||
         !(k==='reconnectionToken'||(['reconnection','skipWebSocketFrames'].includes(k)&&/^(true|false)$/.test(v)))))
      return socket.destroy();
    const upstream=net.connect(3434,'127.0.0.1',()=>{
      upstream.write('GET '+req.url+' HTTP/1.1\r\nHost: '+host+'\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n'+
        'Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: '+key+'\r\nCookie: vscode-tkn='+token+'\r\n\r\n');
      if(head.length) upstream.write(head);
      upstream.pipe(socket).pipe(upstream);
    });
    socket.on('error',()=>upstream.destroy()).on('close',()=>upstream.destroy());
    upstream.on('error',()=>socket.destroy()).on('close',()=>socket.destroy());
  });
  let index;
  function probe(){
    if(!guarded) return setTimeout(probe,100);
    get(target,up=>{
      if(up.statusCode!==200) stop();
      let page='';
      up.on('data',d=>{page+=d;if(page.length>512000) stop()});
      up.on('end',()=>{
        index=landing(page);
        proxy.listen(3435,'127.0.0.1',()=>{clearTimeout(startup);process.stdout.write('ready\n')});
      });
    }).on('error',()=>setTimeout(probe,150));
  }
  probe();
}
"""

PROGRAM = "const guardSource=" + json.dumps(GUARD) + ";\n" + _SUPERVISOR.replace("__COMMIT__", COMMIT)
