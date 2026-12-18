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
  el('groups').replaceChildren();
  for (const [name,fields] of groups) {
    const card = node('section',''), list = node('dl','');
    for (const [key,label] of Object.entries(fields)) list.append(node('dt',label), node('dd',s[key] ?? '—'));
    card.append(node('h2',name),list);
    el('groups').append(card);
  }
  el('raw').replaceChildren();
  for (const [key,n] of Object.entries(s)) el('raw').append(node('dt',key),node('dd',n));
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
  for (const id of ['summary','groups','raw','title','meta','rates']) el(id).replaceChildren();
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
    if (el('dashboard').hidden || err.name === 'NotAllowedError') disconnect();
    else el('state').textContent = '连接异常 · 数据已过期';
    el('error').textContent = err.message;
  } finally {
    if (current === generation) {
      setBusy(false);
      timer = setTimeout(() => update(),2000);
    }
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
el('logout').onclick = disconnect;
el('reload').onclick = () => { if (confirm('确认让当前代理重新加载磁盘上的配置和 TLS 凭据？')) update(true); };
window.addEventListener('pagehide',disconnect);
