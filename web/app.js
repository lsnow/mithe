'use strict';
const el = id => document.getElementById(id);
const groups = [
  ['TLS 握手', {tls_ok:'成功', tls_resumed:'会话恢复', tls_failed:'失败', verify_failed:'证书验证失败'}],
  ['预连接池', {preconnect_ready:'可用', preconnect_pending:'建立中', preconnect_hits:'命中', preconnect_misses:'未命中'}],
  ['TCP Fast Open', {tfo_listener:'监听已启用', tfo_attempts:'尝试', tfo_syn_data:'确认 SYN 数据', tfo_fallbacks:'显式回退'}]
];
let token = '', generation = 0, timer, previous, samples = [], historySamples = [], busy = false;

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
  el('warning').textContent = '';
  el('security').hidden = s.tls12 === undefined;
  if (el('security').hidden) return;
  const client = mode === 'client';
  const remaining = Number(s.server_cert_remaining_s);
  const verified = s.verify_chain_enabled && s.verify_name_enabled;
  const policy = el('policy');
  policy.classList.toggle('warn', client ? !verified : remaining <= 14*86400);
  if (client) {
    if (!verified) el('warning').textContent = '服务器身份验证未完全开启，请检查证书验证设置。';
    else if (s.peer_expiring > 0) el('warning').textContent = '曾连接到证书即将过期的服务器，请确认是否已续期。';
    policy.textContent = `证书链验证${s.verify_chain_enabled ? '开启' : '关闭'} · 主机名验证${s.verify_name_enabled ? '开启' : '关闭'} · 证书剩余 ≤ 14 天的完整握手 ${s.peer_expiring} 次`;
  } else {
    policy.textContent = remaining ? `当前服务端证书剩余 ${Math.floor(remaining/86400)} 天 ${Math.floor(remaining/3600)%24} 小时` : '当前服务端证书已过期或有效期不可用';
    if (remaining <= 14*86400) el('warning').textContent = policy.textContent + '，请检查证书续期。';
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
function monitoring(r, p, mode) {
  el('monitor').hidden = !r || !p;
  if (!r || !p) {
    historySamples = [];
    return;
  }
  const percent = n => n == null ? '—' : (n / 100).toFixed(2) + '%';
  const memory = n => n == null ? '—' : bytes(n * 1024);
  const latency = n => n == null ? '—' : n < 1000 ? n + ' μs' : (n / 1000).toFixed(2) + ' ms';
  const last = historySamples.at(-1);
  if (last && (last.pid !== r.pid || last.sample_ms > r.sample_ms)) historySamples = [];
  if (historySamples.at(-1)?.sample_ms !== r.sample_ms) {
    historySamples.push(r);
    if (historySamples.length > 30) historySamples.shift();
  }
  const peaks = ['cpu_bp','rss_kib'].map((key,i) => {
    const peak = Math.max(0, ...historySamples.map(item => item[key] ?? 0));
    const pts = historySamples.map((item,j) => item[key] == null ? '' :
      `${(30-historySamples.length+j)*800/29},${104-item[key]*100/Math.max(1,peak)}`);
    el(i ? 'rss' : 'cpu').setAttribute('points',pts.join(' '));
    return peak;
  });
  el('usage').replaceChildren(node('span','CPU ' + percent(r.cpu_bp)),node('span','RSS ' + memory(r.rss_kib)));
  el('scale').textContent = `近 30 次 · 独立峰值 ${percent(peaks[0])} / ${memory(peaks[1] || null)}`;
  el('usage').title = `单核为 100%，采样窗口 ${(r.window_ms/1000).toFixed(2)} 秒`;
  metrics(el('resources'),Object.entries({peak:'峰值 RSS',vm:'虚拟内存',threads:'线程',fd:'文件描述符',
    per:'RSS / 活跃连接',newRate:'新连接 / 秒',tcp:'TCP 转发',udp:'UDP 会话'}),{
    peak:memory(r.peak_rss_kib),vm:memory(r.virtual_kib),threads:r.threads,fd:`${r.fds ?? '—'} / ${r.fd_limit ?? '—'}`,
    per:r.rss_per_active_bytes ? bytes(r.rss_per_active_bytes) : '—',newRate:(p.accepts_milli_s/1000).toFixed(2),
    tcp:p.tcp_active,udp:p.udp_active
  });
  const client = mode === 'client';
  metrics(el('performance'),Object.entries({dns:'DNS 平均',connect:'建连平均',tls:'TLS 平均',resumed:client ? 'TLS 恢复命中率' : 'TLS 恢复占比',
    fail:'建连失败率',timeout:'TCP 尝试超时率',tlsFail:'TLS 失败率',pool:'预连接命中率'}),{
    dns:latency(p.dns_avg_us),connect:latency(p.connect_avg_us),tls:latency(p.tls_avg_us),
    resumed:percent(client ? p.tls_offer_hit_bp : p.tls_resumed_bp),
    fail:percent(p.connect_failure_bp),timeout:percent(p.connect_timeout_bp),tlsFail:percent(p.tls_failure_bp),pool:percent(p.preconnect_hit_bp)
  });
  el('performance').title = '耗时按成功操作累计，DNS 含排队、不含缓存；建连计入重试，TCP 超时按单次尝试计算。无样本显示 —。';
  el('muxPanel').hidden = p.mux_connections == null;
  if (!el('muxPanel').hidden) {
    metrics(el('mux'), Object.entries({mux_connections:'物理连接',mux_streams:'当前逻辑流',
      mux_streams_peak:'逻辑流峰值',mux_streams_opened:'累计建流成功',mux_streams_failed:'累计建流失败'}), p);
    el('mux').title = '物理连接含排空中的已认证连接。逻辑流确认后计入，建流失败含确认前取消。';
  }
  metrics(el('dnsCache'), Object.entries({size:'条目 / 容量',hit:'命中率',dns_hits:'正向命中',dns_negative_hits:'否定命中',
    dns_evictions:'容量淘汰',dns_expired:'过期回收',dns_merged:'合并请求',merge:'合并占比'}), {
    ...p, size:`${p.dns_cached ?? '—'} / ${p.dns_cache_size ?? '—'}`,
    hit:percent(p.dns_cache_hit_bp), merge:percent(p.dns_merge_bp)
  });
  el('dnsCache').title = '命中率含正向和否定命中，按实际缓存检查次数计算。合并占比以全部域名请求为分母，不含数字 IP。';
  metrics(el('dnsQueue'), Object.entries({workers:'运行 / 线程',dns_queued:'排队任务',dns_waiters:'等待请求',dns_queries:'实际查询',
    dns_queued_total:'累计排队',delay:'平均等待',dns_full:'队列满',dns_timeouts:'解析超时'}), {
    ...p, workers:`${p.dns_running ?? '—'} / ${p.dns_workers ?? '—'}`, delay:latency(p.dns_queue_avg_us)
  });
  el('dnsQueue').title = '平均等待仅统计经过排队且已提交给线程的任务。多个请求可以共用一次查询。';
  metrics(el('dial'), Object.entries({dial_active:'正在拨号',dial_samples:'成功次数',avg:'平均耗时',max:'最长耗时',
    dial_timeouts:'总超时次数',timeout:'总超时率',connect_ipv4:'IPv4 建连',connect_ipv6:'IPv6 建连',
    connect_parallel:'并行尝试',connect_cancelled:'取消候选'}), {
    ...p, avg:latency(p.dial_avg_us), max:latency(p.dial_max_us), timeout:percent(p.dial_timeout_bp)
  });
  el('dial').title = '成功拨号耗时含解析、TCP 重试及客户端 TLS 握手，不含预连接空闲时间。总超时率按已结束的拨号计算，含失败和取消。';
}
function render(status, s, writable, resources, perf) {
  const seconds = Number(s.uptime_s);
  el('title').textContent = (status.mode === 'client' ? '客户端' : '服务端') + ' · ' + status.version;
  const meta = [writable ? '允许重载' : '只读'];
  if (resources?.cpu_bp != null) meta.push(`CPU ${(resources.cpu_bp / 100).toFixed(2)}%`);
  if (resources?.rss_kib != null) meta.push('内存 ' + bytes(resources.rss_kib * 1024));
  el('meta').textContent = meta.join(' · ');
  el('reload').hidden = !writable;
  el('summary').replaceChildren();
  const uptime = seconds < 60 ? `${seconds} 秒` : `${Math.floor(seconds/3600)} 小时 ${Math.floor(seconds/60)%60} 分钟`;
  for (const [name,value] of [['当前连接数',s.active],['运行时间',uptime],
                               ['累计上传',bytes(Number(s.tcp_up))],['累计下载',bytes(Number(s.tcp_down))]]) {
    const card = node('section','');
    card.append(node('small',name), node('b',value));
    el('summary').append(card);
  }
  cards('groups',groups,s);
  security(status.mode,s);
  monitoring(resources,perf,status.mode);
  const raw = {pid:status.pid,...s};
  for (const [group,values] of [['resources',resources],['performance',perf]]) {
    for (const [k,v] of Object.entries(values ?? {})) raw[group+'.'+k] = v;
  }
  metrics(el('raw'), Object.keys(raw).map(key => [key,key]), raw);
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
  historySamples = [];
  el('monitor').hidden = true;
  el('usage').removeAttribute('title');
  el('token').value = '';
  el('state').textContent = '未连接';
  el('advanced').open = el('allMetrics').open = false;
  el('warning').textContent = el('result').textContent = el('error').textContent = '';
  el('dashboard').hidden = true;
  for (const id of ['summary','groups','negotiated','policy','raw','title','meta','rates','usage','resources','performance','mux','dnsCache','dnsQueue','dial','scale']) el(id).replaceChildren();
  el('suites').querySelector('dl').replaceChildren();
  for (const id of ['up','down','cpu','rss']) el(id).removeAttribute('points');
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
