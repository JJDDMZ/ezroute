// Rendered by EZ Route when installing the global Verge script.
const EZ_BOOTSTRAP_OFFLINE = false;

function captureRoutes(out) {
  const tun = out.tun || {};
  out.tun = {};
  for (const key of ['enable', 'device', 'stack', 'mtu', 'inet4-address']) {
    if (tun[key] !== undefined) out.tun[key] = tun[key];
  }
  Object.assign(out.tun, {
    'auto-route':true, 'auto-detect-interface':false, 'strict-route':true,
    'dns-hijack':['any:53', 'tcp://any:53']
  });
  out.ipv6 = true;
  out['geo-auto-update'] = false;
  delete out.hosts;
}

function rejectTraffic(out) {
  out.mode = 'rule';
  out.proxies = [];
  out['proxy-groups'] = [];
  out.rules = ['MATCH,REJECT'];
  out.sniffer = {enable:false};
  const denied = ['223.5.5.5#REJECT'];
  out.dns = {
    enable:true, listen:'127.0.0.1:1053', ipv6:false,
    'enhanced-mode':'fake-ip', 'fake-ip-range':'198.18.0.1/16',
    'default-nameserver':denied, nameserver:denied,
    'proxy-server-nameserver':denied, 'direct-nameserver':denied,
    'respect-rules':false
  };
  return out;
}

function suspendSubscription(out) {
  // Keep the subscription inert. Active groups could run background health checks.
  out['ez-switch-offline-base'] = {
    proxies:out.proxies, 'proxy-groups':out['proxy-groups'], rules:out.rules,
    'interface-name':out['interface-name']
  };
  delete out['interface-name'];
  return rejectTraffic(out);
}

// Verge may feed a previous result back into main. Undo only our additions,
// then validate everything again, including the currently selected interface.
function subscriptionInput(config) {
  const input = JSON.parse(JSON.stringify(config));
  const saved = input['ez-switch-offline-base'];
  delete input['ez-switch-offline-base'];
  if (input['ez-switch-bootstrap-version'] !== 1) return input;
  if (input['ez-switch-bootstrap-error']) throw new Error('invalid previous result');
  if (saved) {
    input.proxies = saved.proxies;
    input['proxy-groups'] = saved['proxy-groups'];
    input.rules = saved.rules;
  }
  for (const name of ['EZ-Campus', 'EZ-USB-DNS']) {
    const matches = input.proxies.filter(p => p.name === name);
    if (matches.length !== 1 || matches[0].type !== 'direct') throw new Error('invalid outlet');
    input.proxies = input.proxies.filter(p => p.name !== name);
  }
  input.rules = input.rules.map(rule => rule.replace(/,EZ-Campus(,no-resolve)?$/, ',DIRECT$1'));
  return input;
}

function main(config, profileName) {
  try {
    const out = ezSubscriptionNormalizer(subscriptionInput(config));
    captureRoutes(out);
    out.mode = 'rule';
    const pinned = ['10.61.190.8/32', '10.69.255.190/32', '10.65.158.22/32'].map(ip => 'IP-CIDR,' + ip + ',');
    out.rules = [...pinned.map(prefix => prefix + 'REJECT,no-resolve'),
      ...out.rules.filter(rule => !pinned.some(prefix => rule.startsWith(prefix)))];
    for (const node of out.proxies) node['interface-name'] = EZ_BOOTSTRAP_USB;
    out['interface-name'] = EZ_BOOTSTRAP_USB;
    for (const group of out['proxy-groups']) {
      // A filter that empties a group can activate the core's implicit fallback.
      for (const key of ['filter', 'exclude-filter', 'exclude-type', 'interface-name',
        'routing-mark', 'dialer-proxy', 'use', 'include-all', 'include-all-proxies',
        'include-all-providers']) delete group[key];
    }
    out['ez-switch-bootstrap-version'] = 1;
    out['ez-switch-profile-name'] = profileName || '';
    delete out['ez-switch-bootstrap-error'];
    return EZ_BOOTSTRAP_OFFLINE ? suspendSubscription(out) : out;
  } catch (_) {
    // Verge keeps its input when a script throws. Return a valid rejected config.
    const out = {};
    for (const key of ['tun', 'mixed-port', 'port', 'socks-port', 'redir-port',
      'tproxy-port', 'external-controller', 'external-controller-unix',
      'external-controller-tls', 'secret', 'allow-lan', 'bind-address',
      'log-level', 'ipv6', 'find-process-mode']) {
      if (config && config[key] !== undefined) out[key] = config[key];
    }
    out['ez-switch-bootstrap-version'] = 1;
    out['ez-switch-profile-name'] = profileName || '';
    out['ez-switch-bootstrap-error'] = 'unsupported-subscription';
    captureRoutes(out);
    rejectTraffic(out);
    // Retain the two inert placeholders expected by the blocked Swift transaction.
    out['interface-name'] = EZ_BOOTSTRAP_USB;
    out.proxies = ['EZ-Campus', 'EZ-USB-DNS'].map(name =>
      ({name,type:'direct','interface-name':EZ_BOOTSTRAP_USB,'ip-version':'ipv4'}));
    return EZ_BOOTSTRAP_OFFLINE ? suspendSubscription(out) : out;
  }
}
