'use strict';
const el = id => document.getElementById(id);
const groups = [
  ['TLS 握手', {tls_ok:'成功', tls_resumed:'会话恢复', tls_failed:'失败', verify_failed:'证书验证失败'}],
  ['预连接池', {preconnect_ready:'可用', preconnect_pending:'建立中', preconnect_hits:'命中', preconnect_misses:'未命中'}],
  ['TCP Fast Open', {tfo_listener:'监听已启用', tfo_attempts:'尝试', tfo_syn_data:'确认 SYN 数据', tfo_fallbacks:'显式回退'}]
];
let token = '', generation = 0, timer, previous, samples = [], busy = false;

function node(tag, text) {
  const item = document.createElement(tag);
  item.textContent = text;
  return item;
}
function bytes(n) {
  let i = 0;
  while (n >= 1024 && i < 5) { n /= 1024; i++; }
  return n.toFixed(i ? 1 : 0) + ' ' + ['B','KiB','MiB','GiB','TiB','PiB'][i];
}
function plot(s, pid) {
  const now = performance.now();
  const current = [BigInt(s.tcp_up), BigInt(s.tcp_down)];
  if (!previous || previous.pid !== pid || current.some((n,i) => n < previous.values[i])) {
    samples = [];
  } else {
    samples.push(current.map((n,i) => Number(n - previous.values[i]) * 1000 / Math.max(1, now - previous.now)));
    if (samples.length > 30) samples.shift();
  }
  previous = {pid, now, values:current};
  const peak = Math.max(1, ...samples.flat());
  el('rates').replaceChildren();
  ['up','down'].forEach((id,i) => {
    const pts = samples.map((pair,j) => `${(30-samples.length+j)*800/29},${104-pair[i]*100/peak}`);
    el(id).setAttribute('points', pts.join(' '));
    el('rates').append(node('span', (i ? '↓ ' : '↑ ') + (samples.length ? bytes(samples.at(-1)[i])+'/s' : '—')));
  });
}
function metrics(list, entries, s) {
  list.replaceChildren();
  for (const [key,label] of entries) {
    const pair = node('div','');
    pair.append(node('dt',label), node('dd',s[key] ?? '—'));
    list.append(pair);
  }
}
function cards(id, sections, s) {
  el(id).replaceChildren();
  for (const [name,fields] of sections) {
    const card = node('section',''), list = node('dl','');
    metrics(list,Object.entries(fields),s);
    card.append(node(id === 'negotiated' ? 'h3' : 'h2',name),list);
    el(id).append(card);
  }
}
function security(mode, s) {
  el('security').hidden = s.tls12 === undefined;
  if (el('security').hidden) return;
  const client = mode === 'client';
  const remaining = Number(s.server_cert_remaining_s);
  const verified = s.verify_chain_enabled && s.verify_name_enabled;
  const policy = el('policy');
  policy.classList.toggle('warn', client ? !verified : remaining <= 14*86400);
  if (client) {
    policy.textContent = `证书链验证${s.verify_chain_enabled ? '开启' : '关闭'} · 主机名验证${s.verify_name_enabled ? '开启' : '关闭'} · 证书剩余 ≤ 14 天的完整握手 ${s.peer_expiring} 次`;
  } else {
    policy.textContent = remaining ? `当前服务端证书剩余 ${Math.floor(remaining/86400)} 天 ${Math.floor(remaining/3600)%24} 小时` : '当前服务端证书已过期或有效期不可用';
  }
  const sections = [
    ['协议版本', {tls12:'TLS 1.2', tls13:'TLS 1.3', tls_version_other:'其他'}],
    ['加密算法', {tls_aes128_gcm:'AES-128-GCM', tls_aes256_gcm:'AES-256-GCM', tls_chacha20:'ChaCha20-Poly1305', tls_cipher_other:'其他'}],
    ['密钥交换组', {group_x25519:'X25519', group_p256:'P-256', group_p384:'P-384', group_x25519_mlkem768:'X25519MLKEM768', group_other:'其他', group_unknown:'未报告或未交换'}]
  ];
  const suites = {
    suite_1301:'TLS_AES_128_GCM_SHA256', suite_1302:'TLS_AES_256_GCM_SHA384',
    suite_1303:'TLS_CHACHA20_POLY1305_SHA256', suite_1304:'TLS_AES_128_CCM_SHA256',
    suite_1305:'TLS_AES_128_CCM_8_SHA256', suite_c02b:'ECDHE-ECDSA-AES128-GCM-SHA256',
    suite_c02c:'ECDHE-ECDSA-AES256-GCM-SHA384', suite_c02f:'ECDHE-RSA-AES128-GCM-SHA256',
    suite_c030:'ECDHE-RSA-AES256-GCM-SHA384', suite_009e:'DHE-RSA-AES128-GCM-SHA256',
    suite_009f:'DHE-RSA-AES256-GCM-SHA384', suite_cca8:'ECDHE-RSA-CHACHA20-POLY1305',
    suite_cca9:'ECDHE-ECDSA-CHACHA20-POLY1305', suite_ccaa:'DHE-RSA-CHACHA20-POLY1305', suite_other:'其他'
  };
  const used = Object.entries(suites).filter(([key]) => s[key] > 0);
  el('suites').hidden = !used.length;
  metrics(el('suites').querySelector('dl'), used, s);
  if (client) sections.push(['证书验证失败', {verify_expired:'已过期', verify_future:'尚未生效', verify_name:'名称或 IP 不匹配', verify_other:'其他'}]);
  cards('negotiated',sections,s);
}
function render(status, s, writable) {
  const seconds = Number(s.uptime_s);
  el('title').textContent = (status.mode === 'client' ? '客户端' : '服务端') + ' · ' + status.version;
  el('meta').textContent = `PID ${status.pid} · 运行 ${Math.floor(seconds/3600)} 小时 ${Math.floor(seconds/60)%60} 分钟 · ${writable ? '允许重载' : '只读'}`;
  el('reload').hidden = !writable;
  el('summary').replaceChildren();
  for (const [name,value] of [['活跃连接',`${s.active} / ${s.limit}`],['UDP 会话',s.udp],
                               ['TCP 累计上传',bytes(Number(s.tcp_up))],['TCP 累计下载',bytes(Number(s.tcp_down))]]) {
    const card = node('section','');
    card.append(node('small',name), node('b',value));
    el('summary').append(card);
  }
  cards('groups',groups,s);
  security(status.mode,s);
  metrics(el('raw'), Object.keys(s).map(key => [key,key]), s);
  plot(s,status.pid);
  el('login').hidden = true;
  el('dashboard').hidden = false;
  el('state').textContent = '已更新 · ' + new Date().toLocaleTimeString();
}
async function api(cmd) {
  const res = await fetch('/api/'+cmd, {
    method:cmd === 'reload' ? 'POST' : 'GET', headers:{Authorization:'Bearer '+token},
    credentials:'omit', redirect:'error', signal:AbortSignal.timeout(8000)
  });
  if (res.status === 401) throw new DOMException('令牌无效，请重新输入。','NotAllowedError');
  if (!res.ok) throw new Error('管理接口不可用，请检查进程和套接字权限。');
  const reply = JSON.parse(await res.text(), (key,n,ctx) =>
    typeof n === 'number' && !Number.isSafeInteger(n) && ctx ? BigInt(ctx.source) : n);
  if (reply.v !== 1 || typeof reply.ok !== 'boolean') throw new Error('不支持的管理接口响应。');
  return {...reply, writable:res.headers.get('X-Reload-Allowed') === '1'};
}
function disconnect() {
  generation++;
  clearTimeout(timer);
  token = '';
  previous = null;
  samples = [];
  el('token').value = '';
  el('state').textContent = '未连接';
  el('result').textContent = el('error').textContent = '';
  el('dashboard').hidden = true;
  for (const id of ['summary','groups','negotiated','policy','raw','title','meta','rates']) el(id).replaceChildren();
  el('suites').querySelector('dl').replaceChildren();
  for (const id of ['up','down']) el(id).removeAttribute('points');
  el('login').hidden = false;
  setBusy(false);
}
function setBusy(value) {
  busy = value;
  for (const id of ['refresh','reload','connect']) el(id).disabled = value;
}
async function update(reload = false) {
  if (!token || busy) return;
  clearTimeout(timer);
  const current = generation;
  setBusy(true);
  el('error').textContent = '';
  try {
    if (reload) {
      el('result').textContent = '正在重载…';
      const reply = await api('reload');
      if (current !== generation) return;
      el('result').textContent = reply.ok ? '重载成功。' : '重载被拒绝或失败，原配置仍在使用。';
      reload = false;
    }
    const [status,stats] = await Promise.all([api('status'),api('stats')]);
    if (current !== generation) return;
    if (!status.ok || !stats.ok || !status.data || !stats.data) throw new Error('无法读取统计。');
    render(status.data,stats.data,status.writable);
  } catch (err) {
    if (current !== generation) return;
    if (reload) el('result').textContent = '重载结果未知，请检查日志。不会自动重试。';
    if (err.name === 'NotAllowedError') disconnect();
    else if (el('dashboard').hidden) el('state').textContent = '等待代理 · 自动重试';
    else el('state').textContent = '连接异常 · 数据已过期';
    el('error').textContent = err.message;
  } finally {
    if (current === generation) {
      setBusy(false);
      timer = setTimeout(() => update(),2000);
    }
  }
}
async function login() {
  if (!location.hash) return;
  const ticket = location.hash.slice(1);
  history.replaceState(null, '', '/');
  if (!/^login=[0-9a-f]{64}$/.test(ticket)) return;
  disconnect();
  const current = generation;
  setBusy(true);
  el('state').textContent = '正在自动登录…';
  try {
    const response = await fetch('/api/login', {
      method:'POST', headers:{Authorization:'Bearer '+ticket.slice(6)},
      credentials:'omit', redirect:'error', signal:AbortSignal.timeout(8000)
    });
    if (!response.ok) throw new Error();
    const reply = await response.json();
    if (!/^[0-9a-f]{64}$/.test(reply.token)) throw new Error();
    if (current !== generation) return;
    token = reply.token;
    setBusy(false);
    update();
  } catch {
    if (current !== generation) return;
    disconnect();
    el('error').textContent = '登录链接无效、已过期或已使用。请在启动终端按提示生成新链接。';
  }
}
el('connect').onclick = () => {
  token = el('token').value.trim();
  el('token').value = '';
  if (!/^[0-9a-f]{64}$/i.test(token)) {
    token = '';
    el('error').textContent = '请输入 64 位十六进制令牌。';
    return;
  }
  update();
};
el('token').onkeydown = e => { if (e.key === 'Enter') el('connect').click(); };
el('refresh').onclick = () => update();
el('logout').onclick = () => {
  fetch('/api/logout', {method:'POST', headers:{Authorization:'Bearer '+token},
    credentials:'omit', redirect:'error', keepalive:true}).catch(() => {});
  disconnect();
};
el('reload').onclick = () => { if (confirm('确认让当前代理重新加载磁盘上的配置和 TLS 凭据？')) update(true); };
window.addEventListener('pagehide',disconnect);
window.addEventListener('hashchange',login);
login();
