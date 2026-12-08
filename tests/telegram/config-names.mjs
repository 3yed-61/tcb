import assert from 'node:assert/strict';
import { buildConfig, buildTrojanConfig, buildJsonConfig } from '../../js/config-builder.js';
import { buildSingboxConfig } from '../../js/singbox-builder.js';
import { buildClashConfig } from '../../js/clash-builder.js';

const TOKEN = '11111111-2222-4333-8444-555555555555';
const PASSWORD = 'test-password';
const CONFIG_NAME = 'MyVPN';
const DOMAIN = 'worker.example.com';
const IPS = ['1.1.1.1', '2.2.2.2'];
const TLS_PORTS = ['443'];
const WS_PORTS = ['80'];
const FP = 'chrome';
const PROTOCOLS = { vless: true, trojan: true };

function makeSettings({ jsonName = CONFIG_NAME, parsedChain = null, customDomainUsed = false } = {}) {
  return {
    basePath: '/',
    fragEnable: false,
    fragPackets: 'tlshello',
    fragLength: '10-20',
    fragInterval: '10-20',
    fragMaxSplit: '10',
    frag2Enable: false,
    frag2Packets: '1-1',
    frag2Length: '100-200',
    frag2Interval: '10-20',
    frag2MaxSplit: '10',
    fpUnsafeXray: false,
    cipherSuitesXray: '',
    fakeDnsEnable: false,
    ipv6Enable: false,
    lanAccess: false,
    lanUsername: '',
    lanPassword: '',
    remoteDnsVal: 'https://cloudflare-dns.com/dns-query',
    localDnsVal: '8.8.8.8',
    tcpFastOpen: false,
    logLevel: 'warning',
    echEnable: false,
    echDns: 'https://cloudflare-dns.com/dns-query',
    jsonName,
    customDomainUsed,
    customDomain: customDomainUsed ? 'custom.example.com' : '',
    routingCountries: { ir: true, cn: false, ru: false },
    blockRules: {},
    leastPingInterval: '3m',
    leastLoadInterval: '3m',
    leastLoadMode: 'GET',
    leastLoadSampling: '3',
    leastLoadTimeout: '5s',
    parsedChain,
    sanctionDnsVal: '178.22.122.100',
    sanctionBypass: {},
    customBypassRules: { domains: [], ips: [] },
    customBlockRules: { domains: [], ips: [] },
    customSanctionRules: { domains: [] },
    transport: 'ws'
  };
}

const chain = {
  protocol: 'trojan',
  password: 'chain-password',
  address: 'chain.example.net',
  port: 443,
  network: 'tcp',
  security: 'tls',
  sni: 'chain.example.net',
  fp: 'chrome',
  alpn: ['http/1.1']
};

function parseJsonConfig(raw, label) {
  assert.ok(raw, `${label} builder should return a config`);
  return JSON.parse(raw);
}

function assertNamesPrefixed(names, prefix, label) {
  assert.ok(names.length > 0, `${label} should include generated names`);
  for (const name of names) {
    assert.ok(name.startsWith(`${prefix} - `), `${label} name is not prefixed: ${name}`);
  }
}

function assertAllReferencesExist(names, references, label) {
  const available = new Set(names);
  for (const reference of references) {
    assert.ok(available.has(reference), `${label} contains a dangling reference: ${reference}`);
  }
}

// Single VLESS/Trojan URI labels.
const vlessNamed = buildConfig(TOKEN, DOMAIN, IPS[0], 443, 'tls', FP, '/', 'VLESS-IP1-TLS443', true, 'https://cloudflare-dns.com/dns-query', 'ws', CONFIG_NAME);
const trojanNamed = buildTrojanConfig(PASSWORD, DOMAIN, IPS[0], 443, 'tls', FP, '/', 'TROJAN-IP1-TLS443', true, 'https://cloudflare-dns.com/dns-query', CONFIG_NAME);
assert.equal(decodeURIComponent(vlessNamed.split('#')[1]), 'MyVPN - VLESS-IP1-TLS443');
assert.equal(decodeURIComponent(trojanNamed.split('#')[1]), 'MyVPN - TROJAN-IP1-TLS443');
assert.equal(new URL(vlessNamed).searchParams.get('fp'), FP, 'VLESS URI should retain the selected fingerprint parameter');
assert.equal(new URL(trojanNamed).searchParams.get('fp'), FP, 'Trojan URI should retain the selected fingerprint parameter');
const vlessDefault = buildConfig(TOKEN, DOMAIN, IPS[0], 443, 'tls', FP, '/', 'VLESS-IP1-TLS443', false, '', 'ws');
const trojanDefault = buildTrojanConfig(PASSWORD, DOMAIN, IPS[0], 443, 'tls', FP, '/', 'TROJAN-IP1-TLS443', false, '');
assert.equal(decodeURIComponent(vlessDefault.split('#')[1]), 'TCB-VLESS-IP1-TLS443');
assert.equal(decodeURIComponent(trojanDefault.split('#')[1]), 'TCB-TROJAN-IP1-TLS443');

for (const useChain of [false, true]) {
  const settings = makeSettings({ parsedChain: useChain ? chain : null, customDomainUsed: true });

  // Xray: outbound tags and balancer prefixes must remain aligned.
  const xray = parseJsonConfig(buildJsonConfig(TOKEN, PASSWORD, DOMAIN, IPS, TLS_PORTS, WS_PORTS, FP, settings, PROTOCOLS), 'Xray');
  const xrayProxyOutbounds = xray.outbounds.filter((item) => ['vless', 'trojan'].includes(item.protocol));
  assertNamesPrefixed(xrayProxyOutbounds.map((item) => item.tag), CONFIG_NAME, 'Xray proxy outbound');
  assert.ok(xrayProxyOutbounds.every((item) => !item.tag.toLowerCase().includes(FP)), 'Xray node names must not include the TLS fingerprint');
  assert.ok(xrayProxyOutbounds.some((item) => item.tag.includes('-d-')), 'Xray custom-domain outbounds should also receive the name prefix');
  const xrayBalancer = xray.routing.balancers[0];
  const xraySelected = xray.outbounds.filter((item) => xrayBalancer.selector.some((prefix) => item.tag.startsWith(prefix)));
  assert.ok(xraySelected.length > 0, 'Xray balancer selector should match at least one outbound');
  for (const prefix of xrayBalancer.selector) {
    assert.ok(xray.outbounds.some((item) => item.tag.startsWith(prefix)), `Xray selector prefix does not match: ${prefix}`);
  }
  if (useChain) {
    const xrayChainOutbounds = xray.outbounds.filter((item) => item.tag.startsWith(`${CONFIG_NAME} - chain-`));
    assertNamesPrefixed(xrayChainOutbounds.map((item) => item.tag), CONFIG_NAME, 'Xray chain outbound');
    assert.ok(xrayChainOutbounds.every((item) => !item.tag.toLowerCase().includes(FP)), 'Xray chain names must not include the TLS fingerprint');
    assert.ok(xrayChainOutbounds.every((item) => xrayBalancer.selector.some((prefix) => item.tag.startsWith(prefix))), 'Xray chain outbounds must match the balancer selector');
    assert.ok(xrayChainOutbounds.every((item) => xrayProxyOutbounds.some((base) => item.streamSettings.sockopt.dialerProxy === base.tag)), 'Xray chain dialer references must resolve');
  }

  // Sing-box: tags, selectors, and chain detours must stay synchronized.
  const singbox = parseJsonConfig(buildSingboxConfig(TOKEN, PASSWORD, DOMAIN, IPS, TLS_PORTS, WS_PORTS, FP, settings, PROTOCOLS), 'Sing-box');
  const singboxUrltest = singbox.outbounds.find((item) => item.type === 'urltest');
  const singboxSelector = singbox.outbounds.find((item) => item.type === 'selector');
  const singboxProxyOutbounds = singbox.outbounds.filter((item) => ['vless', 'trojan'].includes(item.type));
  assertNamesPrefixed(singboxProxyOutbounds.map((item) => item.tag), CONFIG_NAME, 'Sing-box proxy outbound');
  assert.ok(singboxProxyOutbounds.every((item) => !item.tag.toLowerCase().includes(FP)), 'Sing-box node names must not include the TLS fingerprint');
  const singboxTlsOutbounds = singboxProxyOutbounds.filter((item) => item.tls?.enabled);
  assert.ok(singboxTlsOutbounds.length > 0, 'Sing-box should include TLS proxy outbounds');
  assert.ok(singboxTlsOutbounds.every((item) => item.tls.utls.fingerprint === FP), 'Sing-box TLS outbounds should retain the selected fingerprint');
  assert.ok(singboxProxyOutbounds.some((item) => item.tag.endsWith('-D')), 'Sing-box custom-domain outbounds should also receive the name prefix');
  assert.equal(singboxSelector.tag, `${CONFIG_NAME} - ${useChain ? 'Best Ping 🚀 ⛓️' : 'Best Ping 🚀'}`);
  assert.ok(singboxSelector.outbounds.includes(singboxUrltest.tag), 'Sing-box selector must include the urltest outbound');
  assertAllReferencesExist(singbox.outbounds.map((item) => item.tag), singboxSelector.outbounds, 'Sing-box selector');
  assertAllReferencesExist(singbox.outbounds.map((item) => item.tag), singboxUrltest.outbounds, 'Sing-box urltest');
  assert.equal(singbox.route.final, singboxSelector.tag, 'Sing-box final route should reference the renamed selector');
  assert.equal(singbox.dns.servers.find((item) => item.tag === 'dns-remote').detour, singboxSelector.tag, 'Sing-box DNS detour should reference the renamed selector');
  if (useChain) {
    const singboxChainOutbounds = singbox.outbounds.filter((item) => item.tag.startsWith(`${CONFIG_NAME} - chain-`));
    assertNamesPrefixed(singboxChainOutbounds.map((item) => item.tag), CONFIG_NAME, 'Sing-box chain outbound');
    assert.ok(singboxChainOutbounds.every((item) => !item.tag.toLowerCase().includes(FP)), 'Sing-box chain names must not include the TLS fingerprint');
    for (const item of singboxChainOutbounds) {
      assert.ok(singboxProxyOutbounds.some((base) => base.tag === item.detour), `Sing-box chain detour does not resolve: ${item.detour}`);
    }
  }

  // Clash: proxy names and proxy-group references must stay synchronized.
  const clash = parseJsonConfig(buildClashConfig(TOKEN, PASSWORD, DOMAIN, IPS, TLS_PORTS, WS_PORTS, FP, settings, PROTOCOLS), 'Clash');
  const clashGroups = clash['proxy-groups'];
  const clashSelector = clashGroups.find((item) => item.name === `${CONFIG_NAME} - ${useChain ? 'Best Ping 🚀 ⛓️' : 'Best Ping 🚀'}`);
  const clashUrltest = clashGroups.find((item) => item.type === 'url-test');
  const clashProxyNames = clash.proxies.map((item) => item.name);
  const directProxyNames = clash.proxies.filter((item) => !item.name.startsWith(`${CONFIG_NAME} - chain-`)).map((item) => item.name);
  assertNamesPrefixed(directProxyNames, CONFIG_NAME, 'Clash proxy');
  assert.ok(directProxyNames.every((name) => !name.toLowerCase().includes(FP)), 'Clash proxy names must not include the TLS fingerprint');
  const clashTlsProxies = clash.proxies.filter((item) => !item.name.startsWith(`${CONFIG_NAME} - chain-`) && item.tls === true);
  assert.ok(clashTlsProxies.length > 0, 'Clash should include TLS proxy entries');
  assert.ok(clashTlsProxies.every((item) => item['client-fingerprint'] === FP), 'Clash TLS proxies should retain the selected fingerprint');
  assert.ok(directProxyNames.some((name) => name.endsWith('-D')), 'Clash custom-domain proxies should also receive the name prefix');
  assert.ok(clashSelector, 'Clash selector group should use the custom name');
  assert.ok(clashUrltest, 'Clash url-test group should exist');
  assertAllReferencesExist([...clashProxyNames, ...clashGroups.map((item) => item.name)], clashSelector.proxies, 'Clash selector group');
  assertAllReferencesExist(clashProxyNames, clashUrltest.proxies, 'Clash url-test group');
  if (useChain) {
    const clashChainProxies = clash.proxies.filter((item) => item.name.startsWith(`${CONFIG_NAME} - chain-`));
    assertNamesPrefixed(clashChainProxies.map((item) => item.name), CONFIG_NAME, 'Clash chain proxy');
    assert.ok(clashChainProxies.every((item) => !item.name.toLowerCase().includes(FP)), 'Clash chain names must not include the TLS fingerprint');
    for (const item of clashChainProxies) {
      assert.ok(clashProxyNames.includes(item['dialer-proxy']), `Clash dialer-proxy reference does not resolve: ${item['dialer-proxy']}`);
    }
  }
}

// No custom name: preserve legacy node and group names.
const defaults = makeSettings({ jsonName: '' });
const defaultXray = parseJsonConfig(buildJsonConfig(TOKEN, PASSWORD, DOMAIN, IPS, TLS_PORTS, WS_PORTS, FP, defaults, PROTOCOLS), 'Xray default');
assert.ok(defaultXray.outbounds.some((item) => item.tag === 'vless-proxy-1'));
assert.ok(defaultXray.routing.balancers[0].selector.includes('vless-proxy-'));
const defaultSingbox = parseJsonConfig(buildSingboxConfig(TOKEN, PASSWORD, DOMAIN, IPS, TLS_PORTS, WS_PORTS, FP, defaults, PROTOCOLS), 'Sing-box default');
assert.ok(defaultSingbox.outbounds.some((item) => item.tag === 'VLESS-IP1-TLS443'));
assert.ok(defaultSingbox.outbounds.some((item) => item.tag === 'Best Ping 🚀'));
const defaultClash = parseJsonConfig(buildClashConfig(TOKEN, PASSWORD, DOMAIN, IPS, TLS_PORTS, WS_PORTS, FP, defaults, PROTOCOLS), 'Clash default');
assert.ok(defaultClash.proxies.some((item) => item.name === 'VLESS-IP1-TLS443'));
assert.ok(defaultClash['proxy-groups'].some((item) => item.name === 'Best Ping 🚀'));

console.log('Config naming tests passed (links, Xray, Sing-box, Clash, defaults, and Chain references).');
