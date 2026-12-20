'use strict';
const el = id => document.getElementById(id);
let token = '', generation = 0, timer, previous, samples = [], busy = false;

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
    const rate = document.createElement('span');
    rate.textContent = (i ? '↓ ' : '↑ ') + (samples.length ? bytes(samples.at(-1)[i])+'/s' : '—');
    el('rates').append(rate);
  });
}
function certificateWarning(mode, s) {
  if (s.tls12 === undefined) return '';
  if (mode === 'client') {
    if (!s.verify_chain_enabled || !s.verify_name_enabled) return '服务器身份验证未完全开启，请检查证书验证设置。';
    if (s.peer_expiring > 0) return '曾连接到证书即将过期的服务器，请确认是否已续期。';
  } else {
    const remaining = Number(s.server_cert_remaining_s);
    if (!remaining) return '当前服务端证书已过期或有效期不可用，请检查证书续期。';
    if (remaining <= 14*86400) return `当前服务端证书剩余 ${Math.floor(remaining/86400)} 天 ${Math.floor(remaining/3600)%24} 小时，请检查证书续期。`;
  }
  return '';
}
function render(status, s, writable, resources, perf) {
  const seconds = Number(s.uptime_s);
  el('title').textContent = (status.mode === 'client' ? '客户端' : '服务端') + ' · ' + status.version;
  el('access').textContent = writable ? '允许重载' : '只读';
  el('reload').hidden = !writable;
  el('warning').textContent = certificateWarning(status.mode, s);
  el('active').textContent = s.active ?? '—';
  el('uptime').textContent = seconds < 60 ? `${seconds} 秒` : `${Math.floor(seconds/3600)} 小时 ${Math.floor(seconds/60)%60} 分钟`;
  el('uploaded').textContent = bytes(Number(s.tcp_up));
  el('downloaded').textContent = bytes(Number(s.tcp_down));
  el('cpu').textContent = resources?.cpu_bp == null ? '—' : (resources.cpu_bp / 100).toFixed(2) + '%';
  el('memory').textContent = resources?.rss_kib == null ? '—' : bytes(resources.rss_kib * 1024);
  const us = perf?.connect_avg_us;
  el('latency').textContent = us == null ? '—' : us < 1000 ? us + ' μs' : (us / 1000).toFixed(2) + ' ms';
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
  el('dashboard').hidden = true;
  for (const id of ['warning','result','error','title','access','rates']) el(id).replaceChildren();
  for (const value of el('dashboard').querySelectorAll('dd')) value.textContent = '';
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
    const [status,stats,resources,perf] = await Promise.all(['status','stats','resources','performance'].map(api));
    if (current !== generation) return;
    if (!status.ok || !stats.ok || !status.data || !stats.data) throw new Error('无法读取统计。');
    for (const reply of [resources,perf]) {
      if (reply.error === 'unknown_command') continue; // older proxy core
      if (!reply.ok || reply.data?.pid !== status.data.pid) throw new Error('监控数据暂不可用，正在重试。');
    }
    render(status.data,stats.data,status.writable,resources.data,perf.data);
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
