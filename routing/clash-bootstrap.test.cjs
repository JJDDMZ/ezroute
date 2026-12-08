const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');const vm=require('node:vm');
const fixture=()=>({tun:{enable:true},'mixed-port':7897,proxies:[{name:'new-node',type:'trojan',server:'example.invalid',port:443,password:'fixture'}],'proxy-groups':[{name:'new-group',type:'select',proxies:['new-node','DIRECT']}],rules:['DOMAIN,domestic.example,DIRECT','MATCH,new-group']});
const apply=(c,offline=false)=>{const context=vm.createContext({});vm.runInContext("const EZ_BOOTSTRAP_USB='en5';\nconst ezSubscriptionNormalizer=(()=>{"+fs.readFileSync('routing/clash-usb-wifi.js','utf8')+';return main;})();\n'+fs.readFileSync('routing/clash-bootstrap.js','utf8').replace('const EZ_BOOTSTRAP_OFFLINE = false;', 'const EZ_BOOTSTRAP_OFFLINE = '+offline+';'),context);return JSON.parse(JSON.stringify(context.main(c)));};
test('new subscriptions retain their own groups and domain rules with USB bootstrap outlets',()=>{
 const input=fixture(),out=apply(input);
 assert.equal(out.rules[3],'DOMAIN,domestic.example,EZ-Campus');assert.equal(out.rules[4],'MATCH,new-group');
 assert.deepEqual(out['proxy-groups'][0].proxies,['new-node']);assert.ok(out.proxies.every(p=>p['interface-name']==='en5'));
 assert.equal(out.tun.enable,true);assert.equal(out['mixed-port'],7897);assert.equal(out['ez-switch-bootstrap-error'],undefined);
});
test('unsupported subscription returns explicit rejection without providers or background proxies',()=>{
 const input=fixture();input['proxy-providers']={remote:{type:'http',url:'https://example.invalid/secret'}};
 const out=apply(input);assert.deepEqual(out.rules,['MATCH,REJECT']);assert.deepEqual(out['proxy-groups'],[]);
 assert.equal(out.proxies.filter(p=>p.type!=='direct').length,0);assert.equal(out['proxy-providers'],undefined);assert.deepEqual(out.dns.nameserver,['223.5.5.5#REJECT']);
 assert.equal(out['ez-switch-bootstrap-error'],'unsupported-subscription');assert.equal(out.tun.enable,true);
});
test('unsafe direct catch-all and chained node return blocked configuration',()=>{
 for(const change of [c=>c.rules=['MATCH,DIRECT'],c=>c.proxies[0]['dialer-proxy']='DIRECT']){const c=fixture();change(c);assert.deepEqual(apply(c).rules,['MATCH,REJECT']);}
});
test('lab IP is blocked at bootstrap until EZ Switch establishes a campus outlet',()=>{
 const out=apply(fixture());
 assert.equal(out.rules[2],'IP-CIDR,10.65.158.22/32,REJECT,no-resolve');
 assert.equal(out.rules[0],'IP-CIDR,10.61.190.8/32,REJECT,no-resolve');
});
test('portal stays blocked until a campus outlet is verified',()=>{
 const input=fixture();
 input.rules.unshift('IP-CIDR,10.69.255.190/32,new-group,no-resolve');
 assert.deepEqual(apply(input).rules.filter(r=>r.includes('10.69.255.190')),
   ['IP-CIDR,10.69.255.190/32,REJECT,no-resolve']);
});
test('global script is idempotent when Verge runs it on its own output',()=>{
 const once=apply(fixture());
 const twice=apply(once);
 assert.deepEqual(twice,once);
 assert.equal(twice['ez-switch-bootstrap-error'],undefined);
 assert.equal(twice.proxies.filter(p=>p.name==='EZ-Campus').length,1);
 assert.equal(twice.proxies.filter(p=>p.name==='EZ-USB-DNS').length,1);
});

test('offline bootstrap leaves no active nodes, checks, rules or DNS uplinks',()=>{
 const once=apply(fixture(),true);
 assert.deepEqual(once.rules,['MATCH,REJECT']);
 assert.deepEqual(once.proxies,[]);
 assert.deepEqual(once['proxy-groups'],[]);
 assert.deepEqual(once.dns.nameserver,['223.5.5.5#REJECT']);
 assert.equal(once['interface-name'],undefined);
 assert.equal(once['ez-switch-offline-base'].rules.at(-1),'MATCH,new-group');
 assert.deepEqual(apply(once,true),once);
 assert.deepEqual(apply(once),apply(fixture()));
});

test('repeated bootstrap validates marked configs and removes stale interface overrides',()=>{
 const old=apply(fixture());
 old.mode='global';
 old.proxies[0]['interface-name']='en0';
 Object.assign(old['proxy-groups'][0],{filter:'never-match','interface-name':'en0'});
 old['proxy-groups'][0].proxies.push('DIRECT');
 old.tun['route-exclude-address']=['::/0'];
 assert.deepEqual(apply(old),apply(fixture()));
 old.proxies[0]['dialer-proxy']='DIRECT';
 assert.equal(apply(old)['ez-switch-bootstrap-error'],'unsupported-subscription');
});
