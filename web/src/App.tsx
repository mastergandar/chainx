import { useEffect, useState, useCallback } from 'react';
import { api, getToken, setToken } from './api';
import type { APIState, CertStatus, DNSProbeResult, ExitBenchResult, ExitNode, Inbound, NetAudit, User } from './types';

type Tab = 'chains' | 'protocols' | 'dns' | 'subs' | 'logs' | 'argox';
type SubFormat = 'xkeen-mihomo' | 'mihomo-provider' | 'mihomo' | 'xray-outbounds' | 'xray-dns' | 'uri';

export default function App() {
  const [authed, setAuthed] = useState<boolean>(Boolean(getToken()));
  const [password, setPassword] = useState('');
  const [loginErr, setLoginErr] = useState('');
  const [state, setState] = useState<APIState | null>(null);
  const [tab, setTab] = useState<Tab>('chains');
  const [toast, setToast] = useState('');
  const [light, setLight] = useState(false);
  const [builderOpen, setBuilderOpen] = useState(false);
  const [selectedInboundId, setSelectedInboundId] = useState('hy2');

  const notify = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? '' : cur)), 2800);
  }, []);

  const loadState = useCallback(async () => {
    try {
      const s = await api.state();
      setState(s);
    } catch (e) {
      if ((e as Error).message === 'UNAUTHORIZED') {
        setAuthed(false);
      } else {
        notify(`Ошибка загрузки: ${(e as Error).message}`);
      }
    }
  }, [notify]);

  useEffect(() => {
    if (authed) loadState();
  }, [authed, loadState]);

  useEffect(() => {
    document.documentElement.classList.toggle('light', light);
  }, [light]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginErr('');
    try {
      const { token } = await api.login(password);
      setToken(token);
      setPassword('');
      setAuthed(true);
    } catch (err) {
      setLoginErr((err as Error).message);
    }
  };

  if (!authed) {
    return (
      <div className="min-h-screen flex items-center justify-center p-4 bg-[var(--bg)] text-[var(--fg)]">
        <form
          onSubmit={handleLogin}
          className="w-full max-w-sm rounded-2xl bg-[var(--card)] border border-[var(--border)] p-6 space-y-4"
        >
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-[var(--primary)] text-[var(--primary-fg)] font-bold flex items-center justify-center">
              CX
            </div>
            <div>
              <h1 className="font-semibold text-base leading-tight">ChainX Panel</h1>
              <p className="text-xs text-[var(--muted)]">Dual-Core · Mihomo + Xray</p>
            </div>
          </div>
          <label className="block space-y-1.5 text-xs">
            <span className="text-[var(--muted)]">Пароль администратора</span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Из логов первого запуска"
              autoFocus
              className="w-full px-3 py-2 rounded-lg bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)] focus:outline-none focus:border-[var(--primary)]"
            />
          </label>
          {loginErr && <div className="text-xs text-[var(--err)]">{loginErr}</div>}
          <button
            type="submit"
            className="w-full py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-fg)] font-semibold text-xs hover:opacity-90"
          >
            Войти
          </button>
        </form>
      </div>
    );
  }

  if (!state) {
    return (
      <div className="min-h-screen flex items-center justify-center text-xs text-[var(--muted)]">
        Загрузка состояния ChainX...
      </div>
    );
  }

  const navItems: { id: Tab; icon: string; label: string; count?: number }[] = [
    { id: 'chains', icon: '⛓', label: 'Цепочки', count: state.chains.length },
    { id: 'protocols', icon: '⚡', label: `Протоколы (${state.inbounds.length})` },
    { id: 'dns', icon: '🌐', label: 'DNS', count: state.dns?.servers?.length },
    { id: 'subs', icon: '👥', label: 'Пользователи & Подписки' },
    { id: 'logs', icon: '📋', label: 'Логи & Сеть' },
    { id: 'argox', icon: '🛡️', label: 'ArgoX & Настройки' },
  ];

  return (
    <div className="min-h-screen flex flex-col md:flex-row bg-[var(--bg)] text-[var(--fg)]">
      {/* Sidebar */}
      <aside className="bg-[var(--sidebar)] border-b md:border-b-0 md:border-r border-[var(--border)] md:w-64 shrink-0 flex flex-col">
        <div className="px-4 py-3.5 border-b border-[var(--border)] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-[var(--primary)] text-[var(--primary-fg)] font-bold text-xs flex items-center justify-center shrink-0">
              CX
            </div>
            <div className="min-w-0">
              <div className="font-semibold text-sm leading-tight truncate">ChainX Panel</div>
              <div className="text-xs text-[var(--muted)] truncate">Mihomo + Xray</div>
            </div>
          </div>
          <button
            onClick={() => setLight((v) => !v)}
            className="text-xs px-2 py-1 rounded border border-[var(--border)] text-[var(--muted)] hover:text-[var(--fg)]"
            title="Переключить тему"
          >
            {light ? '🌙' : '☀️'}
          </button>
        </div>

        <nav className="flex md:flex-col gap-1 p-2 overflow-x-auto whitespace-nowrap">
          {navItems.map((item) => (
            <button
              key={item.id}
              onClick={() => setTab(item.id)}
              className={`px-3 py-2 rounded-lg border text-xs font-medium flex items-center gap-2 text-left transition-colors shrink-0 ${
                tab === item.id
                  ? 'badge-primary'
                  : 'border-transparent text-[var(--muted)] hover:text-[var(--fg)]'
              }`}
            >
              <span>{item.icon}</span>
              <span>{item.label}</span>
              {item.count !== undefined && (
                <span className="ml-auto px-1.5 py-0.5 rounded-full bg-[var(--card)] border border-[var(--border)] font-mono text-xs">
                  {item.count}
                </span>
              )}
            </button>
          ))}
        </nav>

        <div className="hidden md:block mt-auto p-3 border-t border-[var(--border)] space-y-2 text-xs">
          <div className="p-2.5 rounded-lg bg-[var(--card)] border border-[var(--border)] space-y-1.5">
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Xray</span>
              <span className={state.xrayStatus.dryRun ? 'text-[var(--warn)] font-mono' : state.xrayStatus.running ? 'text-[var(--ok)] font-mono' : 'text-[var(--muted)] font-mono'}>
                {state.xrayStatus.dryRun ? 'dry-run' : state.xrayStatus.running ? 'active' : 'config-only'}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">API</span>
              <span className="font-mono">{state.xrayStatus.apiServer}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Перезагрузки</span>
              <span className="font-mono">{state.xrayStatus.reloadCount}</span>
            </div>
          </div>
          <button
            onClick={async () => {
              await api.logout().catch(() => {});
              setToken('');
              setAuthed(false);
            }}
            className="w-full py-1.5 rounded-lg border border-[var(--border)] text-[var(--muted)] hover:text-[var(--fg)]"
          >
            Выйти
          </button>
        </div>
      </aside>

      {/* Main */}
      <main className="flex-1 min-w-0 flex flex-col">
        <header className="px-4 md:px-6 py-3 border-b border-[var(--border)] bg-[var(--card)] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <span className="w-2 h-2 rounded-full bg-[var(--ok)]" />
            <span className="font-semibold text-sm font-mono truncate">{state.settings.serverHost}</span>
            <span className="px-2 py-0.5 rounded-full border badge-ok text-xs font-mono">
              ArgoX Coexist: 0 conflicts
            </span>
            {state.xrayStatus.lastReload && (
              <span className="text-xs text-[var(--muted)] font-mono">
                reload: {state.xrayStatus.lastReload}
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={async () => {
                try {
                  const s = await api.reloadXray();
                  setState(s);
                  notify('Конфиг Xray применён');
                } catch (e) {
                  notify(`Ошибка: ${(e as Error).message}`);
                }
              }}
              className="px-3 py-1.5 rounded-lg border border-[var(--border)] text-xs font-medium hover:border-[var(--primary)]"
            >
              ↻ Reload
            </button>
            <button
              onClick={() => {
                setTab('chains');
                setBuilderOpen(true);
              }}
              className="px-3 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-fg)] text-xs font-semibold hover:opacity-90"
            >
              + Собрать цепочку
            </button>
          </div>
        </header>

        <div className="p-4 md:p-6 space-y-5 min-w-0">
          {tab === 'chains' && (
            <ChainsTab
              state={state}
              setState={setState}
              builderOpen={builderOpen}
              setBuilderOpen={setBuilderOpen}
              notify={notify}
            />
          )}
          {tab === 'protocols' && (
            <ProtocolsTab
              state={state}
              setState={setState}
              selectedId={selectedInboundId}
              setSelectedId={setSelectedInboundId}
              notify={notify}
            />
          )}
          {tab === 'dns' && <DNSTab state={state} setState={setState} notify={notify} />}
          {tab === 'subs' && <SubsTab state={state} setState={setState} notify={notify} />}
          {tab === 'logs' && <LogsTab state={state} setState={setState} notify={notify} />}
          {tab === 'argox' && <ArgoXTab state={state} setState={setState} reloadState={loadState} notify={notify} />}
        </div>
      </main>

      {toast && (
        <div className="fixed bottom-4 right-4 z-50 px-3.5 py-2.5 rounded-lg bg-[var(--card)] border border-[var(--ok)] text-xs font-medium shadow-lg flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-[var(--ok)]" />
          <span>{toast}</span>
        </div>
      )}
    </div>
  );
}

// ---- CHAINS TAB ----
function ChainsTab({
  state,
  setState,
  builderOpen,
  setBuilderOpen,
  notify,
}: {
  state: APIState;
  setState: (s: APIState) => void;
  builderOpen: boolean;
  setBuilderOpen: (v: boolean) => void;
  notify: (m: string) => void;
}) {
  const [name, setName] = useState('');
  const [mode, setMode] = useState<'server' | 'e2e'>('server');
  const [inboundId, setInboundId] = useState(state.inbounds[1]?.id || state.inbounds[0]?.id || 'hy2');
  const [exit1, setExit1] = useState(state.exits.find((e) => !e.builtin)?.id || state.exits[0]?.id || 'direct');
  const [exit2, setExit2] = useState('');
  const [uriInput, setUriInput] = useState('');
  const [pinging, setPinging] = useState(false);

  const inboundMap = Object.fromEntries(state.inbounds.map((i) => [i.id, i]));
  const exitMap = Object.fromEntries(state.exits.map((e) => [e.id, e]));

  const previewAssessment = (() => {
    const ib = inboundMap[inboundId];
    const exs = [exitMap[exit1], exit2 ? exitMap[exit2] : undefined].filter(Boolean) as ExitNode[];
    if (!ib) return { level: 'ok', label: 'OK', desc: '' };
    const hasTCP = ib.udpQuality === 'tcp' || exs.some((e) => e.udpQuality === 'tcp');
    const hasXUDP = ib.udpQuality === 'xudp' || exs.some((e) => e.udpQuality === 'xudp');
    if (hasTCP) return { level: 'err', label: 'UDP-over-TCP (Web Only)', desc: 'Для браузера ок, для онлайн-игр будут потери и HoL-blocking.' };
    if (hasXUDP) return { level: 'warn', label: 'TCP / XUDP (Умеренно)', desc: 'Стабильно для веба/Discord; при потерях возможны микро-фризы.' };
    return { level: 'ok', label: 'Gaming UDP OK', desc: 'Нативный UDP на каждом звене (QUIC / SS-2022 / WireGuard).' };
  })();

  const handleImportUri = async () => {
    if (!uriInput.trim()) return;
    try {
      const res = await api.importExit(uriInput.trim());
      setState(res.state);
      const imported = res.exit as ExitNode;
      setExit1(imported.id);
      setUriInput('');
      notify(`Импортировано: ${imported.name}`);
    } catch (e) {
      notify(`Ошибка парсинга: ${(e as Error).message}`);
    }
  };

  const handleCreateChain = async () => {
    try {
      const exitIds = exit2 && exit2 !== exit1 ? [exit1, exit2] : [exit1];
      const res = await api.createChain({ name, mode, inboundId, exitIds });
      setState(res.state);
      setName('');
      setExit2('');
      setBuilderOpen(false);
      notify('Цепочка создана и применена');
    } catch (e) {
      notify(`Ошибка: ${(e as Error).message}`);
    }
  };

  const enabledCount = state.inbounds.filter((i) => i.enabled).length;

  return (
    <div className="space-y-5">
      {/* Auto-Best summary strip */}
      <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="text-sm font-semibold">🚀 Auto-Best</span>
            <span className="text-xs font-mono text-[var(--muted)]">URLTEST · {enabledCount}/{state.inbounds.length}</span>
          </div>
          <span className="px-2 py-0.5 rounded-full border badge-ok text-xs font-mono">6 протоколов</span>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
          {state.inbounds.map((ib) => (
            <div
              key={ib.id}
              className={`rounded-lg border p-2.5 ${ib.enabled ? 'bg-[var(--bg)] border-[var(--border)]' : 'opacity-45 bg-[var(--bg)] border-[var(--border)]'}`}
            >
              <div className="text-xs font-semibold truncate">{ib.name}</div>
              <div className="mt-1.5 flex items-center justify-between gap-1 text-xs font-mono">
                <span className="text-[var(--muted)] truncate">{ib.tag}</span>
                <span className="text-[var(--ok)]">:{ib.port}</span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Builder */}
      {builderOpen && (
        <div className="rounded-xl bg-[var(--card)] border border-[var(--primary)] p-4 space-y-4">
          <div className="flex items-center justify-between border-b border-[var(--border)] pb-2.5">
            <div>
              <h2 className="text-sm font-semibold">Конструктор цепочки за 2 клика</h2>
              <p className="text-xs text-[var(--muted)]">Выбери вход, режим и 1–2 выходных звена.</p>
            </div>
            <button onClick={() => setBuilderOpen(false)} className="text-xs px-2.5 py-1 rounded border border-[var(--border)] text-[var(--muted)]">
              Закрыть
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <label className="space-y-1">
              <span className="text-[var(--muted)] block">Название</span>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Gaming RU → DE"
                className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)]"
              />
            </label>
            <div className="space-y-1">
              <span className="text-[var(--muted)] block">Режим</span>
              <div className="grid grid-cols-2 gap-1.5">
                <button
                  type="button"
                  onClick={() => setMode('server')}
                  className={`py-1.5 rounded-lg border text-xs font-medium ${mode === 'server' ? 'badge-primary' : 'border-[var(--border)] text-[var(--muted)]'}`}
                >
                  ⚡ Server
                </button>
                <button
                  type="button"
                  onClick={() => setMode('e2e')}
                  className={`py-1.5 rounded-lg border text-xs font-medium ${mode === 'e2e' ? 'badge-primary' : 'border-[var(--border)] text-[var(--muted)]'}`}
                >
                  🔒 E2E
                </button>
              </div>
            </div>
            <label className="space-y-1">
              <span className="text-[var(--muted)] block">Входной протокол</span>
              <select
                value={inboundId}
                onChange={(e) => setInboundId(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)]"
              >
                {state.inbounds.map((ib) => (
                  <option key={ib.id} value={ib.id}>
                    {ib.name} (:{ib.port})
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[var(--muted)] block">Exit-звено 1</span>
              <select
                value={exit1}
                onChange={(e) => setExit1(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)]"
              >
                {state.exits.map((ex) => (
                  <option key={ex.id} value={ex.id}>
                    {ex.name} · {ex.protocol}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs">
            <label className="space-y-1">
              <span className="text-[var(--muted)] block">Exit-звено 2 (опционально)</span>
              <select
                value={exit2}
                onChange={(e) => setExit2(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] text-[var(--fg)]"
              >
                <option value="">— Без 2-го звена —</option>
                {state.exits.map((ex) => (
                  <option key={ex.id} value={ex.id}>
                    {ex.name} · {ex.protocol}
                  </option>
                ))}
              </select>
            </label>

            <div className="space-y-1">
              <span className="text-[var(--muted)] block">+ Импорт URI (vless / hy2 / ss / trojan / socks5 / WireGuard)</span>
              <div className="flex gap-1.5">
                <input
                  value={uriInput}
                  onChange={(e) => setUriInput(e.target.value)}
                  placeholder="ss://...@185.10.20.30:41022#DE-SS22"
                  className="flex-1 min-w-0 px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono text-[var(--fg)]"
                />
                <button
                  type="button"
                  onClick={handleImportUri}
                  className="px-3 py-1.5 rounded-lg border border-[var(--border)] hover:border-[var(--primary)] shrink-0"
                >
                  Парсить
                </button>
              </div>
            </div>
          </div>

          <div className={`rounded-lg border p-3 text-xs ${previewAssessment.level === 'ok' ? 'badge-ok' : previewAssessment.level === 'warn' ? 'badge-warn' : 'badge-err'}`}>
            <div className="font-semibold">Анализатор UDP/Gaming: {previewAssessment.label}</div>
            <div className="opacity-90 mt-0.5">{previewAssessment.desc}</div>
          </div>

          <div className="flex justify-end gap-2">
            <button onClick={handleCreateChain} className="px-4 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-fg)] text-xs font-semibold">
              Создать и применить
            </button>
          </div>
        </div>
      )}

      {/* Active Chains */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-semibold">Активные цепочки маршрутизации</h2>
          <div className="flex gap-2 text-xs">
            <span className="px-2 py-0.5 rounded border badge-ok">Gaming UDP</span>
            <span className="px-2 py-0.5 rounded border badge-warn">TCP / XUDP</span>
            <span className="px-2 py-0.5 rounded border badge-err">HoL-blocking</span>
          </div>
        </div>

        {state.chains.length === 0 && (
          <div className="rounded-xl bg-[var(--card)] border border-dashed border-[var(--border)] p-8 text-center text-xs text-[var(--muted)]">
            Цепочек пока нет. Нажми «+ Собрать цепочку», чтобы создать первый маршрут.
          </div>
        )}

        {state.chains.map((ch) => {
          const ib = inboundMap[ch.inboundId];
          const exits = ch.exitIds.map((eid) => exitMap[eid]).filter(Boolean);
          const stroke = ch.assessment.level === 'ok' ? 'var(--ok)' : ch.assessment.level === 'warn' ? 'var(--warn)' : 'var(--err)';
          const dashCls = ch.assessment.level === 'ok' ? 'pipe-animated' : 'pipe-dashed-slow';
          const badgeCls = ch.assessment.level === 'ok' ? 'badge-ok' : ch.assessment.level === 'warn' ? 'badge-warn' : 'badge-err';

          const pipeNodes = [
            { role: 'ВХОД', title: ib?.name || ch.inboundId, sub: `:${ib?.port || 0} · ${ib?.tag || ''}` },
            { role: ch.mode === 'e2e' ? 'E2E' : 'VPS', title: ch.mode === 'e2e' ? 'dialer-proxy' : 'Xray Cascade', sub: ch.mode === 'e2e' ? 'Сквозной' : 'Hot-Reload' },
            ...exits.map((ex, i) => ({
              role: exits.length > 1 ? `EXIT ${i + 1}` : 'EXIT',
              title: ex.name,
              sub: `${ex.protocol} · ${ex.region}`,
            })),
          ];

          return (
            <article key={ch.id} className="rounded-xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-sm font-semibold">{ch.name}</h3>
                  <span className={`px-2 py-0.5 rounded-full border text-xs ${ch.mode === 'e2e' ? 'badge-primary' : 'badge-neutral'}`}>
                    {ch.mode === 'e2e' ? '🔒 Client E2E' : '⚡ Server-side'}
                  </span>
                  <span className={`px-2 py-0.5 rounded-full border text-xs ${badgeCls}`}>{ch.assessment.short}</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className={`px-2 py-0.5 rounded-full border text-xs font-mono ${badgeCls}`}>
                    ~{ch.assessment.estimatedPingMs} ms
                  </span>
                  <button
                    onClick={async () => {
                      const s = await api.deleteChain(ch.id);
                      setState(s);
                      notify('Цепочка удалена');
                    }}
                    className="px-2 py-0.5 rounded border border-[var(--border)] text-xs text-[var(--muted)] hover:text-[var(--err)]"
                  >
                    ✕
                  </button>
                </div>
              </div>

              {/* Signal-Path pipeline */}
              <div className="flex flex-col lg:flex-row lg:items-stretch gap-1">
                {pipeNodes.map((n, idx) => (
                  <div key={idx} className="flex flex-col lg:flex-row lg:items-center flex-1 min-w-0">
                    <div className={`flex-1 min-w-[130px] rounded-lg border p-2.5 ${idx === 0 ? 'border-[var(--primary)] bg-[var(--bg)]' : 'border-[var(--border)] bg-[var(--bg)]'}`}>
                      <div className="text-xs font-mono text-[var(--muted)]">{n.role}</div>
                      <div className="text-xs font-semibold truncate mt-0.5">{n.title}</div>
                      <div className="text-xs font-mono text-[var(--muted)] truncate">{n.sub}</div>
                    </div>
                    {idx < pipeNodes.length - 1 && (
                      <div className="hidden lg:flex items-center w-12 shrink-0 px-1">
                        <svg viewBox="0 0 48 14" className="w-full h-3.5 overflow-visible">
                          <line x1="0" y1="7" x2="39" y2="7" stroke={stroke} strokeWidth="2.5" className={dashCls} />
                          <polygon points="39,2 47,7 39,12" fill={stroke} />
                        </svg>
                      </div>
                    )}
                  </div>
                ))}
              </div>

              {/* 1-click Exit switcher */}
              <div className="pt-3 border-t border-[var(--border)] space-y-2">
                <div className="text-xs text-[var(--muted)]">Быстрая смена Exit-ноды (1 клик → обновление Xray):</div>
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
                  {state.exits.map((ex) => {
                    const active = ch.exitIds[0] === ex.id;
                    return (
                      <button
                        key={ex.id}
                        onClick={async () => {
                          try {
                            const s = await api.swapChainExit(ch.id, ex.id, 0);
                            setState(s);
                            notify(`Exit переключён на ${ex.name}`);
                          } catch (e) {
                            notify(`Ошибка: ${(e as Error).message}`);
                          }
                        }}
                        className={`text-left rounded-lg border px-2.5 py-2 transition-all ${
                          active ? 'node-selected' : 'bg-[var(--bg)] border-[var(--border)] hover:border-[var(--primary)]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1">
                          <span className="text-xs font-semibold truncate">{ex.name}</span>
                          <span className="text-xs font-mono text-[var(--muted)]">
                            {ex.pingMs > 0 ? `${ex.pingMs}` : ex.pingMs < 0 ? '×' : '—'}
                          </span>
                        </div>
                        <div className="text-xs font-mono text-[var(--muted)] truncate">{ex.tag}</div>
                      </button>
                    );
                  })}
                </div>
              </div>
            </article>
          );
        })}
      </div>

      {/* Exit Pool */}
      <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold">Пул Exit-нод ({state.exits.length})</h3>
          <button
            disabled={pinging}
            onClick={async () => {
              setPinging(true);
              try {
                const s = await api.pingExits();
                setState(s);
                notify('Пинг Exit-нод обновлён');
              } finally {
                setPinging(false);
              }
            }}
            className="px-3 py-1 rounded-lg border border-[var(--border)] text-xs hover:border-[var(--primary)] disabled:opacity-50"
          >
            {pinging ? 'Проверка...' : 'Проверить пинг'}
          </button>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {state.exits.map((ex) => (
            <div key={ex.id} className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-3 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-xs font-semibold truncate">
                  {ex.name} <span className="text-[var(--muted)] font-normal">· {ex.protocol}</span>
                </div>
                <div className="text-xs font-mono text-[var(--muted)] truncate">
                  {ex.address}{ex.port > 0 ? `:${ex.port}` : ''}
                </div>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <span className={`px-2 py-0.5 rounded-full border text-xs font-mono ${ex.pingMs > 0 ? 'badge-ok' : ex.pingMs < 0 ? 'badge-err' : 'badge-neutral'}`}>
                  {ex.pingMs > 0 ? `${ex.pingMs}ms` : ex.pingMs < 0 ? 'timeout' : ex.region}
                </span>
                {!ex.builtin && (
                  <button
                    onClick={async () => {
                      const s = await api.deleteExit(ex.id);
                      setState(s);
                      notify(`Удалена нода ${ex.name}`);
                    }}
                    className="text-xs text-[var(--muted)] hover:text-[var(--err)] px-1"
                  >
                    ✕
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ---- PROTOCOLS TAB ----
function ProtocolsTab({
  state,
  setState,
  selectedId,
  setSelectedId,
  notify,
}: {
  state: APIState;
  setState: (s: APIState) => void;
  selectedId: string;
  setSelectedId: (id: string) => void;
  notify: (m: string) => void;
}) {
  const selected: Inbound = state.inbounds.find((i) => i.id === selectedId) || state.inbounds[0];
  const [port, setPort] = useState(String(selected.port));
  const [sni, setSni] = useState(selected.sni);
  const [hop, setHop] = useState(selected.portHopping || '');

  useEffect(() => {
    setPort(String(selected.port));
    setSni(selected.sni);
    setHop(selected.portHopping || '');
  }, [selected.id, selected.port, selected.sni, selected.portHopping]);

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-base font-semibold">Входные протоколы (6 входов)</h2>
        <p className="text-xs text-[var(--muted)]">Порты 40001–40006 не пересекаются с дефолтными портами ArgoX (30000+).</p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
        {state.inbounds.map((ib) => (
          <button
            key={ib.id}
            onClick={() => setSelectedId(ib.id)}
            className={`text-left rounded-xl border p-4 transition-all ${
              ib.id === selected.id ? 'node-selected' : 'bg-[var(--card)] border-[var(--border)] hover:border-[var(--primary)]'
            } ${!ib.enabled ? 'opacity-55' : ''}`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold truncate">{ib.name}</span>
              <span className="w-2 h-2 rounded-full" style={{ background: ib.enabled ? 'var(--ok)' : 'var(--muted)' }} />
            </div>
            <div className="text-xs text-[var(--muted)] mt-1">{ib.network.toUpperCase()} · {ib.security}</div>
            <div className="mt-3 flex items-center justify-between text-xs font-mono">
              <span className="text-[var(--muted)]">{ib.tag}</span>
              <span className={`px-2 py-0.5 rounded-full border ${ib.enabled ? 'badge-ok' : 'badge-neutral'}`}>
                :{ib.port}
              </span>
            </div>
          </button>
        ))}
      </div>

      <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] pb-3">
          <div>
            <h3 className="text-sm font-semibold">{selected.name}</h3>
            <p className="text-xs text-[var(--muted)]">{selected.note}</p>
          </div>
          <button
            onClick={async () => {
              const s = await api.updateInbound(selected.id, { enabled: !selected.enabled });
              setState(s);
              notify(`${selected.name}: ${!selected.enabled ? 'включён' : 'выключен'}`);
            }}
            className={`px-3 py-1.5 rounded-lg border text-xs font-medium ${selected.enabled ? 'badge-ok' : 'badge-neutral'}`}
          >
            {selected.enabled ? '● Включён' : '○ Выключен'}
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <label className="space-y-1">
            <span className="text-[var(--muted)] block">Порт</span>
            <input
              type="number"
              value={port}
              onChange={(e) => setPort(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted)] block">SNI</span>
            <input
              value={sni}
              onChange={(e) => setSni(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
            />
          </label>
          {selected.id === 'hy2' && (
            <label className="space-y-1">
              <span className="text-[var(--muted)] block">Port Hopping</span>
              <input
                value={hop}
                onChange={(e) => setHop(e.target.value)}
                placeholder="52000:53000"
                className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
              />
            </label>
          )}
        </div>
        <div className="flex justify-end">
          <button
            onClick={async () => {
              try {
                const s = await api.updateInbound(selected.id, {
                  port: Number(port),
                  sni,
                  portHopping: selected.id === 'hy2' ? hop : undefined,
                });
                setState(s);
                notify('Параметры протокола сохранены');
              } catch (e) {
                notify(`Ошибка: ${(e as Error).message}`);
              }
            }}
            className="px-4 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-fg)] text-xs font-semibold"
          >
            Сохранить
          </button>
        </div>
      </div>
    </div>
  );
}

// ---- SUBS TAB ----
function SubsTab({
  state,
  setState,
  notify,
}: {
  state: APIState;
  setState: (s: APIState) => void;
  notify: (m: string) => void;
}) {
  const [selectedUserId, setSelectedUserId] = useState(state.users[0]?.id || '');
  const [format, setFormat] = useState<SubFormat>('mihomo-provider');
  const [preview, setPreview] = useState('');
  const [newName, setNewName] = useState('');
  const [newCore, setNewCore] = useState<'mihomo' | 'xray' | 'android'>('xray');

  const user: User | undefined = state.users.find((u) => u.id === selectedUserId) || state.users[0];
  const subPath = user ? `/sub/${user.token}/${format}${format === 'uri' ? '?raw=1' : ''}` : '';

  useEffect(() => {
    if (!subPath) return;
    api.fetchSub(subPath).then(setPreview).catch((e) => setPreview(`Ошибка: ${e.message}`));
  }, [subPath, state.chains, state.inbounds, state.users]);

  const toggleChainForUser = async (u: User, chainId: string) => {
    const exists = u.chainIds.includes(chainId);
    const next = exists ? u.chainIds.filter((c) => c !== chainId) : [...u.chainIds, chainId];
    const s = await api.updateUser(u.id, { chainIds: next });
    setState(s);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold">Пользователи и Dual-Core подписки</h2>
          <p className="text-xs text-[var(--muted)]">Выбери пользователя, чтобы увидеть и скопировать его живые конфиги для Mihomo, Xray (XKeen) или Android.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <input
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder="Имя друга"
            className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
          />
          <select
            value={newCore}
            onChange={(e) => setNewCore(e.target.value as 'mihomo' | 'xray' | 'android')}
            className="px-2.5 py-1.5 rounded-lg bg-[var(--card)] border border-[var(--border)]"
          >
            <option value="mihomo">Mihomo</option>
            <option value="xray">Xray</option>
            <option value="android">Android</option>
          </select>
          <button
            onClick={async () => {
              if (!newName.trim()) return;
              const res = await api.createUser({
                name: newName.trim(),
                coreHint: newCore,
                chainIds: state.chains.map((c) => c.id),
              });
              setState(res.state);
              setNewName('');
              notify('Пользователь создан');
            }}
            className="px-3 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-fg)] font-semibold"
          >
            + Добавить
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {state.users.map((u) => (
          <div
            key={u.id}
            onClick={() => setSelectedUserId(u.id)}
            className={`cursor-pointer rounded-xl border p-4 space-y-3 transition-all ${
              user?.id === u.id ? 'node-selected' : 'bg-[var(--card)] border-[var(--border)]'
            }`}
          >
            <div className="flex items-center justify-between">
              <div>
                <div className="text-sm font-semibold">{u.name}</div>
                <div className="text-xs font-mono text-[var(--muted)]">{u.coreHint}</div>
              </div>
              {state.users.length > 1 && (
                <button
                  onClick={async (e) => {
                    e.stopPropagation();
                    const s = await api.deleteUser(u.id);
                    setState(s);
                    notify('Пользователь удалён');
                  }}
                  className="text-xs text-[var(--muted)] hover:text-[var(--err)]"
                >
                  ✕
                </button>
              )}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {state.chains.map((ch) => {
                const on = u.chainIds.includes(ch.id);
                return (
                  <button
                    key={ch.id}
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleChainForUser(u, ch.id);
                    }}
                    className={`px-2 py-0.5 rounded border text-xs ${on ? 'badge-ok' : 'badge-neutral'}`}
                  >
                    {ch.name}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </div>

      {user && (
        <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2">
            <div className="flex gap-1.5 overflow-x-auto whitespace-nowrap">
              {([
                ['xkeen-mihomo', 'XKeen-Mihomo (Zashboard)'],
                ['mihomo-provider', 'Mihomo provider'],
                ['mihomo', 'Mihomo full'],
                ['xray-outbounds', 'Xray 04_outbounds.json'],
                ['xray-dns', 'Xray 03_dns.json'],
                ['uri', 'Android URI'],
              ] as [SubFormat, string][]).map(([f, label]) => (
                <button
                  key={f}
                  onClick={() => setFormat(f)}
                  className={`px-2.5 py-1 rounded-lg border text-xs font-medium ${
                    format === f ? 'badge-primary' : 'border-transparent text-[var(--muted)] hover:text-[var(--fg)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            <div className="flex gap-2">
              <button
                onClick={() => {
                  const fullUrl = `${window.location.origin}/sub/${user.token}/${format}`;
                  navigator.clipboard?.writeText(fullUrl);
                  notify('URL подписки скопирован');
                }}
                className="px-2.5 py-1 rounded-lg border border-[var(--border)] text-xs hover:border-[var(--primary)]"
              >
                Копировать URL
              </button>
              <button
                onClick={() => {
                  navigator.clipboard?.writeText(preview);
                  notify('Конфиг скопирован');
                }}
                className="px-2.5 py-1 rounded-lg border border-[var(--border)] text-xs hover:border-[var(--primary)]"
              >
                Копировать конфиг
              </button>
            </div>
          </div>
          <pre className="p-4 text-xs font-mono overflow-x-auto m-0 leading-relaxed">{preview}</pre>
        </div>
      )}
    </div>
  );
}

// ---- DNS TAB ----
const DNS_QUICK_DOMAINS = ['cloudflare.com', 'discord.com', 'youtube.com', 'store.steampowered.com'];

function DNSTab({
  state,
  setState,
  notify,
}: {
  state: APIState;
  setState: (s: APIState) => void;
  notify: (m: string) => void;
}) {
  const [domain, setDomain] = useState(state.dns.testDomain || 'cloudflare.com');
  const [probing, setProbing] = useState(false);
  const [results, setResults] = useState<Record<string, DNSProbeResult>>({});
  const [fastestId, setFastestId] = useState('');

  // Add / ad-hoc test form
  const [newName, setNewName] = useState('');
  const [newAddr, setNewAddr] = useState('');
  const [newProto, setNewProto] = useState('');
  const [newRole, setNewRole] = useState<'primary' | 'fallback' | 'bootstrap'>('fallback');
  const [newDomains, setNewDomains] = useState('');
  const [adhocResult, setAdhocResult] = useState<DNSProbeResult | null>(null);
  const [adhocLoading, setAdhocLoading] = useState(false);

  const runProbeAll = async (targetDomain?: string) => {
    const d = (targetDomain ?? domain).trim() || 'cloudflare.com';
    setProbing(true);
    try {
      const res = await api.probeDNS({ domain: d });
      const map: Record<string, DNSProbeResult> = {};
      for (const r of res.results) {
        map[r.serverId] = r;
      }
      setResults(map);
      setFastestId(res.fastestId);
      notify(`Проверено ${res.results.length} DNS на ${res.domain}`);
    } catch (e) {
      notify(`Ошибка проверки: ${(e as Error).message}`);
    } finally {
      setProbing(false);
    }
  };

  const runAdhocProbe = async () => {
    if (!newAddr.trim()) return;
    setAdhocLoading(true);
    setAdhocResult(null);
    try {
      const res = await api.probeDNS({
        address: newAddr.trim(),
        protocol: newProto || undefined,
        name: newName.trim() || undefined,
        domain: domain.trim() || 'cloudflare.com',
      });
      setAdhocResult(res.results[0] || null);
    } catch (e) {
      notify(`Ошибка: ${(e as Error).message}`);
    } finally {
      setAdhocLoading(false);
    }
  };

  const handleAddServer = async () => {
    if (!newAddr.trim()) return;
    try {
      const domains = newDomains
        .split(',')
        .map((d) => d.trim())
        .filter(Boolean);
      const res = await api.addDNSServer({
        name: newName.trim(),
        protocol: newProto,
        address: newAddr.trim(),
        role: newRole,
        domains,
      });
      setState(res.state);
      setNewName('');
      setNewAddr('');
      setNewProto('');
      setNewDomains('');
      setAdhocResult(null);
      notify(`Добавлен DNS: ${res.server.name}`);
    } catch (e) {
      notify(`Ошибка: ${(e as Error).message}`);
    }
  };

  const protoBadge = (p: string) => {
    const enc = p === 'doh' || p === 'dot' || p === 'doq';
    return (
      <span className={`px-2 py-0.5 rounded border text-xs font-mono ${enc ? 'badge-primary' : 'badge-neutral'}`}>
        {p.toUpperCase()}{enc ? ' 🔒' : ''}
      </span>
    );
  };

  return (
    <div className="space-y-5">
      {/* Header & probe controls */}
      <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold">Проверка и настройка DNS</h2>
            <p className="text-xs text-[var(--muted)]">
              Поддержка DoH, DoT, DoQ, UDP и TCP. Настройки применяются к Xray VPS, Mihomo config.yaml и XKeen 03_dns.json.
            </p>
          </div>
          <button
            onClick={async () => {
              const s = await api.updateDNS({ enabled: !state.dns.enabled });
              setState(s);
              notify(`DNS: ${!state.dns.enabled ? 'включён' : 'выключен'}`);
            }}
            className={`px-3 py-1.5 rounded-lg border text-xs font-medium ${state.dns.enabled ? 'badge-ok' : 'badge-neutral'}`}
          >
            {state.dns.enabled ? '● DNS включён' : '○ DNS выключен'}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <input
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="Тестовый домен"
            className="flex-1 min-w-[180px] px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
          />
          <button
            disabled={probing}
            onClick={() => runProbeAll()}
            className="px-4 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-fg)] font-semibold disabled:opacity-50"
          >
            {probing ? 'Проверка...' : '⚡ Проверить все DNS'}
          </button>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {DNS_QUICK_DOMAINS.map((d) => (
            <button
              key={d}
              onClick={() => {
                setDomain(d);
                runProbeAll(d);
              }}
              className={`px-2 py-0.5 rounded-full border text-xs font-mono ${
                domain === d ? 'badge-primary' : 'border-[var(--border)] text-[var(--muted)] hover:text-[var(--fg)]'
              }`}
            >
              {d}
            </button>
          ))}
        </div>
      </div>

      {/* DNS servers list */}
      <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-[var(--border)] text-[var(--muted)]">
              <th className="px-4 py-2.5 font-medium">DNS-сервер</th>
              <th className="px-4 py-2.5 font-medium">Протокол</th>
              <th className="px-4 py-2.5 font-medium">Роль</th>
              <th className="px-4 py-2.5 font-medium">Результат проверки</th>
              <th className="px-4 py-2.5 font-medium text-right">Действия</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border)]">
            {state.dns.servers.map((srv) => {
              const r = results[srv.id];
              const isFastest = fastestId && fastestId === srv.id;
              return (
                <tr key={srv.id} className={!srv.enabled ? 'opacity-55' : ''}>
                  <td className="px-4 py-3 min-w-[200px]">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold">{srv.name}</span>
                      {isFastest && <span className="px-1.5 py-0.5 rounded border badge-ok text-xs">🏆 Fastest</span>}
                    </div>
                    <div className="font-mono text-[var(--muted)] mt-0.5 break-all">{srv.address}</div>
                    {srv.domains && srv.domains.length > 0 && (
                      <div className="flex flex-wrap gap-1 mt-1">
                        {srv.domains.map((dm) => (
                          <span key={dm} className="px-1.5 py-0.5 rounded border badge-neutral font-mono text-xs">
                            {dm}
                          </span>
                        ))}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3">{protoBadge(srv.protocol)}</td>
                  <td className="px-4 py-3">
                    <select
                      value={srv.role}
                      onChange={async (e) => {
                        const s = await api.updateDNSServer(srv.id, { role: e.target.value });
                        setState(s);
                      }}
                      className="px-2 py-1 rounded bg-[var(--bg)] border border-[var(--border)] text-xs font-mono"
                    >
                      <option value="primary">primary</option>
                      <option value="fallback">fallback</option>
                      <option value="bootstrap">bootstrap</option>
                    </select>
                  </td>
                  <td className="px-4 py-3 min-w-[220px]">
                    {!r ? (
                      <span className="text-[var(--muted)]">Не проверялся</span>
                    ) : r.ok ? (
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className={`px-2 py-0.5 rounded-full border font-mono ${r.poisoned ? 'badge-err' : 'badge-ok'}`}>
                            {r.latencyMs} ms
                          </span>
                          {r.tlsInfo && <span className="px-1.5 py-0.5 rounded border badge-primary font-mono">{r.tlsInfo}</span>}
                          {r.poisoned && <span className="px-1.5 py-0.5 rounded border badge-err">⚠️ Возможна подмена (bogon)</span>}
                        </div>
                        {r.answers && r.answers.length > 0 && (
                          <div className="font-mono text-[var(--muted)]">{r.answers.slice(0, 3).join(', ')}</div>
                        )}
                        {r.note && <div className="text-[var(--muted)]">{r.note}</div>}
                      </div>
                    ) : (
                      <span className="text-[var(--err)] font-mono">{r.error || 'Ошибка'}</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right whitespace-nowrap space-x-2">
                    <button
                      onClick={async () => {
                        const s = await api.updateDNSServer(srv.id, { enabled: !srv.enabled });
                        setState(s);
                      }}
                      className={`px-2.5 py-1 rounded border text-xs ${srv.enabled ? 'badge-ok' : 'badge-neutral'}`}
                    >
                      {srv.enabled ? 'Вкл' : 'Выкл'}
                    </button>
                    {!srv.builtin && (
                      <button
                        onClick={async () => {
                          const s = await api.deleteDNSServer(srv.id);
                          setState(s);
                          notify(`Удалён DNS: ${srv.name}`);
                        }}
                        className="px-2 py-1 rounded border border-[var(--border)] text-[var(--muted)] hover:text-[var(--err)]"
                      >
                        ✕
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Add / probe custom DNS */}
      <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-3 text-xs">
        <h3 className="text-sm font-semibold">+ Добавить / проверить свой DNS</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
          <label className="space-y-1">
            <span className="text-[var(--muted)] block">Адрес (URL или IP:порт)</span>
            <input
              value={newAddr}
              onChange={(e) => setNewAddr(e.target.value)}
              placeholder="https://dns.adguard-dns.com/dns-query"
              className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted)] block">Название (опц.)</span>
            <input
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="AdGuard DoH"
              className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted)] block">Протокол</span>
            <select
              value={newProto}
              onChange={(e) => setNewProto(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
            >
              <option value="">Автоопределение</option>
              <option value="doh">DoH (https://)</option>
              <option value="dot">DoT (tls://)</option>
              <option value="doq">DoQ (quic://)</option>
              <option value="udp">UDP (:53)</option>
              <option value="tcp">TCP (:53)</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted)] block">Роль</span>
            <select
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as 'primary' | 'fallback' | 'bootstrap')}
              className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
            >
              <option value="primary">primary</option>
              <option value="fallback">fallback</option>
              <option value="bootstrap">bootstrap</option>
            </select>
          </label>
        </div>

        <label className="space-y-1 block">
          <span className="text-[var(--muted)] block">Split-DNS домены (опционально, через запятую, например: geosite:google, discord.com)</span>
          <input
            value={newDomains}
            onChange={(e) => setNewDomains(e.target.value)}
            placeholder="geosite:google, discord.com"
            className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
          />
        </label>

        {adhocResult && (
          <div className={`rounded-lg border p-2.5 flex flex-wrap items-center gap-2 ${adhocResult.ok && !adhocResult.poisoned ? 'badge-ok' : 'badge-err'}`}>
            <span className="font-mono font-semibold">{adhocResult.protocol.toUpperCase()}</span>
            {adhocResult.ok ? (
              <>
                <span className="font-mono">{adhocResult.latencyMs} ms</span>
                {adhocResult.tlsInfo && <span className="font-mono">{adhocResult.tlsInfo}</span>}
                {adhocResult.answers && <span className="font-mono">{adhocResult.answers.join(', ')}</span>}
                {adhocResult.poisoned && <span>⚠️ Возможна подмена (bogon)</span>}
                {adhocResult.note && <span>{adhocResult.note}</span>}
              </>
            ) : (
              <span className="font-mono">{adhocResult.error}</span>
            )}
          </div>
        )}

        <div className="flex justify-end gap-2">
          <button
            disabled={adhocLoading || !newAddr.trim()}
            onClick={runAdhocProbe}
            className="px-3 py-1.5 rounded-lg border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-50"
          >
            {adhocLoading ? 'Проверка...' : 'Проверить'}
          </button>
          <button
            disabled={!newAddr.trim()}
            onClick={handleAddServer}
            className="px-4 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-fg)] font-semibold disabled:opacity-50"
          >
            + Добавить
          </button>
        </div>
      </div>

      {/* Global DNS settings */}
      <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-3 text-xs">
        <h3 className="text-sm font-semibold">Глобальные параметры DNS</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 items-end">
          <label className="space-y-1">
            <span className="text-[var(--muted)] block">QueryStrategy (Xray)</span>
            <select
              value={state.dns.queryStrategy}
              onChange={async (e) => {
                const s = await api.updateDNS({ queryStrategy: e.target.value as 'UseIPv4' | 'UseIP' | 'UseIPv6' });
                setState(s);
                notify('QueryStrategy обновлён');
              }}
              className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
            >
              <option value="UseIPv4">UseIPv4</option>
              <option value="UseIP">UseIP (dual-stack)</option>
              <option value="UseIPv6">UseIPv6</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted)] block">Mihomo Mode</span>
            <select
              value={state.dns.mihomoMode}
              onChange={async (e) => {
                const s = await api.updateDNS({ mihomoMode: e.target.value as 'fake-ip' | 'redir-host' });
                setState(s);
                notify('Mihomo Mode обновлён');
              }}
              className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
            >
              <option value="fake-ip">fake-ip</option>
              <option value="redir-host">redir-host</option>
            </select>
          </label>
          <label className="flex items-center gap-2 px-2.5 py-2 rounded-lg bg-[var(--bg)] border border-[var(--border)] cursor-pointer">
            <input
              type="checkbox"
              checked={state.dns.disableCache}
              onChange={async (e) => {
                const s = await api.updateDNS({ disableCache: e.target.checked });
                setState(s);
              }}
            />
            <span>DisableCache</span>
          </label>
          <label className="flex items-center gap-2 px-2.5 py-2 rounded-lg bg-[var(--bg)] border border-[var(--border)] cursor-pointer">
            <input
              type="checkbox"
              checked={state.dns.disableFallback}
              onChange={async (e) => {
                const s = await api.updateDNS({ disableFallback: e.target.checked });
                setState(s);
              }}
            />
            <span>DisableFallback</span>
          </label>
        </div>
      </div>
    </div>
  );
}

// ---- LOGS TAB ----
function LogsTab({
  state,
  setState,
  notify,
}: {
  state: APIState;
  setState: (s: APIState) => void;
  notify: (m: string) => void;
}) {
  const [view, setView] = useState<'logs' | 'net'>('logs');
  const [source, setSource] = useState<'xray' | 'access' | 'panel' | 'cert'>('xray');
  const [content, setContent] = useState('Загрузка логов...');
  const [filter, setFilter] = useState('');
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [loading, setLoading] = useState(false);

  const [netAudit, setNetAudit] = useState<NetAudit | null>(null);
  const [benchResults, setBenchResults] = useState<ExitBenchResult[] | null>(null);
  const [benching, setBenching] = useState(false);
  const [optimizing, setOptimizing] = useState(false);

  const loadLogs = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const res = await api.getLogs(source, 200);
      setContent(res.content || '');
    } catch (e) {
      setContent(`Ошибка загрузки логов: ${(e as Error).message}`);
    } finally {
      if (!quiet) setLoading(false);
    }
  }, [source]);

  const loadAudit = useCallback(async () => {
    try {
      setNetAudit(await api.netAudit());
    } catch (e) {
      notify(`Ошибка аудита сети: ${(e as Error).message}`);
    }
  }, [notify]);

  useEffect(() => {
    if (view === 'logs') loadLogs(false);
    if (view === 'net') loadAudit();
  }, [view, loadLogs, loadAudit]);

  useEffect(() => {
    if (view !== 'logs' || !autoRefresh) return;
    const id = setInterval(() => loadLogs(true), 3000);
    return () => clearInterval(id);
  }, [view, autoRefresh, loadLogs]);

  const lines = content.split('\n').filter((line) => {
    if (!filter.trim()) return true;
    return line.toLowerCase().includes(filter.trim().toLowerCase());
  });

  const sources: { id: 'xray' | 'access' | 'panel' | 'cert'; label: string }[] = [
    { id: 'xray', label: 'Xray Core (error.log)' },
    { id: 'access', label: 'Xray Трафик (access.log)' },
    { id: 'panel', label: 'ChainX Panel' },
    { id: 'cert', label: 'TLS / Сертификаты' },
  ];

  const logLevel = state.settings.xrayLogLevel || 'warning';

  const verdictBadge = (v: ExitBenchResult['verdict']) => {
    switch (v) {
      case 'excellent':
        return <span className="px-2 py-0.5 rounded-full border badge-ok">🎯 Идеально для игр</span>;
      case 'good':
        return <span className="px-2 py-0.5 rounded-full border badge-primary">✅ Стабильно</span>;
      case 'unstable':
        return <span className="px-2 py-0.5 rounded-full border badge-warn">⚠️ Нестабильно</span>;
      default:
        return <span className="px-2 py-0.5 rounded-full border badge-err">❌ Недоступен</span>;
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2">
        <button
          onClick={() => setView('logs')}
          className={`px-3.5 py-2 rounded-lg border text-xs font-semibold ${
            view === 'logs' ? 'badge-primary' : 'bg-[var(--card)] border-[var(--border)] text-[var(--muted)] hover:text-[var(--fg)]'
          }`}
        >
          📋 Живые логи
        </button>
        <button
          onClick={() => setView('net')}
          className={`px-3.5 py-2 rounded-lg border text-xs font-semibold ${
            view === 'net' ? 'badge-primary' : 'bg-[var(--card)] border-[var(--border)] text-[var(--muted)] hover:text-[var(--fg)]'
          }`}
        >
          ⚡ Оптимизация сети &amp; Jitter
        </button>
      </div>

      {view === 'net' ? (
        <div className="space-y-4 text-xs">
          {/* Jitter & Loss Benchmark */}
          <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold">Бенчмарк маршрутов (Jitter &amp; Потери Entry → Exit)</h2>
                <p className="text-[var(--muted)]">Серия из 8 реальных замеров (TCP для Vision/gRPC, QUIC/UDP для HY2/H3/MASQUE).</p>
              </div>
              <button
                disabled={benching}
                onClick={async () => {
                  setBenching(true);
                  try {
                    const res = await api.netBench();
                    setBenchResults(res.results);
                    setState(res.state);
                    notify('Бенчмарк завершён');
                  } catch (e) {
                    notify(`Ошибка бенчмарка: ${(e as Error).message}`);
                  } finally {
                    setBenching(false);
                  }
                }}
                className="px-4 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-fg)] font-semibold disabled:opacity-50"
              >
                {benching ? '⏳ Замеряю (8x)...' : '⚡ Запустить тест стабильности (8 замеров)'}
              </button>
            </div>

            {benchResults ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted)]">
                      <th className="py-2 pr-3 font-medium">Exit-нода</th>
                      <th className="py-2 px-3 font-medium">Протокол</th>
                      <th className="py-2 px-3 font-medium">Min / Avg / Max</th>
                      <th className="py-2 px-3 font-medium">Jitter</th>
                      <th className="py-2 px-3 font-medium">Потери</th>
                      <th className="py-2 pl-3 font-medium">Вердикт</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border)] font-mono">
                    {benchResults.map((r) => (
                      <tr key={r.exitId}>
                        <td className="py-2.5 pr-3 font-sans font-medium">{r.name}</td>
                        <td className="py-2.5 px-3 text-[var(--muted)]">{r.protocol}</td>
                        <td className="py-2.5 px-3">{r.verdict === 'down' ? '—' : `${r.minMs} / ${r.avgMs} / ${r.maxMs} ms`}</td>
                        <td className={`py-2.5 px-3 ${r.jitterMs <= 5 ? 'text-[var(--ok)]' : r.jitterMs <= 15 ? 'text-[var(--warn)]' : 'text-[var(--err)]'}`}>
                          {r.verdict === 'down' ? '—' : `${r.jitterMs} ms`}
                        </td>
                        <td className={`py-2.5 px-3 ${r.lossPct === 0 ? 'text-[var(--ok)]' : 'text-[var(--err)]'}`}>
                          {r.lossPct}%
                        </td>
                        <td className="py-2.5 pl-3 font-sans">{verdictBadge(r.verdict)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-3 rounded-lg bg-[var(--bg)] border border-[var(--border)] text-[var(--muted)]">
                Нажми «Запустить тест стабильности», чтобы измерить джиттер и потери пакетов до каждой Exit-ноды.
              </div>
            )}
          </div>

          {/* Linux Kernel Low-Latency Tuner */}
          <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold">Тюнинг ядра Linux и Xray Low-Latency</h2>
                {netAudit && (
                  <span className={`px-2 py-0.5 rounded-full border ${netAudit.allOk ? 'badge-ok' : 'badge-warn'}`}>
                    {netAudit.allOk ? '✅ Профиль применён' : '⚠️ Есть что ускорить'}
                  </span>
                )}
                {netAudit && (
                  <span className="font-mono text-[var(--muted)]">
                    Load: {netAudit.loadAvg} · RAM: {netAudit.memSummary}
                  </span>
                )}
              </div>
              <button
                disabled={optimizing}
                onClick={async () => {
                  setOptimizing(true);
                  try {
                    const updated = await api.netOptimize();
                    setNetAudit(updated);
                    notify('Low-Latency профиль ядра применён');
                  } catch (e) {
                    notify(`Ошибка тюнинга: ${(e as Error).message}`);
                  } finally {
                    setOptimizing(false);
                  }
                }}
                className="px-4 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-fg)] font-semibold disabled:opacity-50"
              >
                {optimizing ? 'Применяю...' : '🚀 Применить Low-Latency профиль ядра'}
              </button>
            </div>

            {netAudit && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {netAudit.items.map((it) => (
                  <div key={it.key} className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-3 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-medium truncate">{it.label}</div>
                      <div className="font-mono text-[11px] text-[var(--muted)] truncate">{it.key}</div>
                    </div>
                    <div className="text-right font-mono shrink-0">
                      <span className={`px-2 py-0.5 rounded-full border ${it.ok ? 'badge-ok' : 'badge-warn'}`}>
                        {it.current}
                      </span>
                      {!it.ok && <div className="text-[10px] text-[var(--muted)] mt-0.5">рек. {it.recommended}</div>}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      ) : (
      <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-1.5">
            {sources.map((s) => (
              <button
                key={s.id}
                onClick={() => setSource(s.id)}
                className={`px-3 py-1.5 rounded-lg border text-xs font-medium ${
                  source === s.id ? 'badge-primary' : 'bg-[var(--bg)] border-[var(--border)] text-[var(--muted)] hover:text-[var(--fg)]'
                }`}
              >
                {s.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <label className="flex items-center gap-1.5">
              <span className="text-[var(--muted)]">Уровень Xray:</span>
              <select
                value={logLevel}
                onChange={async (e) => {
                  try {
                    const updated = await api.updateSettings({ xrayLogLevel: e.target.value });
                    setState(updated);
                    notify(`Уровень логов Xray: ${e.target.value} (перезагрузка...)`);
                  } catch (err) {
                    notify(`Ошибка: ${(err as Error).message}`);
                  }
                }}
                className="px-2 py-1 rounded bg-[var(--bg)] border border-[var(--border)] font-mono"
              >
                <option value="error">error</option>
                <option value="warning">warning</option>
                <option value="info">info (+трафик)</option>
                <option value="debug">debug</option>
              </select>
            </label>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <input
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Фильтр (например: grpc, hysteria, error, 13.143)..."
            className="flex-1 min-w-[200px] px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
          />
          <label className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] cursor-pointer">
            <input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} />
            <span>Авто (3s)</span>
          </label>
          <button
            onClick={() => loadLogs(false)}
            disabled={loading}
            className="px-3 py-1.5 rounded-lg border border-[var(--border)] hover:border-[var(--primary)] disabled:opacity-50"
          >
            ↻ Обновить
          </button>
          {(source === 'xray' || source === 'access') && (
            <button
              onClick={async () => {
                try {
                  await api.clearLogs();
                  notify('Логи Xray очищены');
                  loadLogs(false);
                } catch (err) {
                  notify(`Ошибка: ${(err as Error).message}`);
                }
              }}
              className="px-3 py-1.5 rounded-lg border border-[var(--border)] text-[var(--muted)] hover:text-[var(--err)]"
            >
              Очистить
            </button>
          )}
        </div>

        <div className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-3 font-mono text-[11px] leading-relaxed overflow-auto max-h-[62vh] whitespace-pre-wrap break-all">
          {lines.length === 0 ? (
            <div className="text-[var(--muted)]">Нет строк по фильтру.</div>
          ) : (
            lines.map((line, i) => {
              const low = line.toLowerCase();
              let cls = 'text-[var(--fg)]';
              if (low.includes('[error]') || low.includes('failed') || low.includes('error:') || low.includes('enhance_your_calm') || low.includes('timeout')) {
                cls = 'text-[var(--err)]';
              } else if (low.includes('[warning]') || low.includes('[warn]') || low.includes('deprecated')) {
                cls = 'text-[var(--warn)]';
              } else if (low.includes('accepted') || low.includes('✅')) {
                cls = 'text-[var(--ok)]';
              }
              return (
                <div key={i} className={cls}>
                  {line}
                </div>
              );
            })
          )}
        </div>
      </div>
      )}
    </div>
  );
}

// ---- TLS CERT CARD ----
function CertCard({
  state,
  reloadState,
  notify,
}: {
  state: APIState;
  reloadState: () => Promise<void>;
  notify: (m: string) => void;
}) {
  const [status, setStatus] = useState<CertStatus | null>(null);
  const [domain, setDomain] = useState('');
  const [email, setEmail] = useState('');
  const [applyAsHost, setApplyAsHost] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [prevJobState, setPrevJobState] = useState<string>('idle');

  const fetchStatus = useCallback(async () => {
    try {
      const s = await api.certStatus();
      setStatus(s);
      if (prevJobState === 'running' && s.jobState === 'succeeded') {
        await reloadState();
        notify('Сертификат выпущен и применён в Xray!');
      } else if (prevJobState === 'running' && s.jobState === 'failed') {
        notify(`Ошибка выпуска сертификата: ${s.lastError || 'см. лог'}`);
      }
      setPrevJobState(s.jobState);
    } catch {
      // ignore transient errors
    }
  }, [prevJobState, reloadState, notify]);

  useEffect(() => {
    fetchStatus();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (status?.jobState !== 'running') return;
    const id = setInterval(fetchStatus, 1500);
    return () => clearInterval(id);
  }, [status?.jobState, fetchStatus]);

  const cert = status?.cert;
  const isRunning = status?.jobState === 'running';

  return (
    <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-sm font-semibold">SSL / TLS Сертификат (Let&apos;s Encrypt)</h2>
          {cert?.exists ? (
            <span className={`px-2 py-0.5 rounded-full border ${cert.selfSigned ? 'badge-warn' : 'badge-ok'}`}>
              {cert.selfSigned ? '⚠️ Self-Signed' : "✅ Let's Encrypt"}
            </span>
          ) : (
            <span className="px-2 py-0.5 rounded-full border badge-neutral">Не найден</span>
          )}
          {status && (
            <span className={`px-2 py-0.5 rounded-full border font-mono ${status.port80Free ? 'badge-ok' : 'badge-warn'}`}>
              {status.port80Free ? 'Порт 80 свободен' : 'Порт 80 занят'}
            </span>
          )}
        </div>
        <button
          onClick={fetchStatus}
          className="px-2.5 py-1 rounded border border-[var(--border)] text-[var(--muted)] hover:text-[var(--fg)]"
        >
          ↻ Обновить статус
        </button>
      </div>

      {cert?.exists && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 p-3 rounded-lg bg-[var(--bg)] border border-[var(--border)]">
          <div>
            <div className="text-[var(--muted)]">Домен / Subject</div>
            <div className="font-mono font-medium truncate">{cert.subject || '—'}</div>
          </div>
          <div>
            <div className="text-[var(--muted)]">Издатель</div>
            <div className="font-mono truncate">{cert.issuer || '—'}</div>
          </div>
          <div>
            <div className="text-[var(--muted)]">Действует до</div>
            <div className="font-mono">
              {cert.notAfter || '—'}{' '}
              <span className={cert.daysLeft < 15 ? 'text-[var(--err)]' : 'text-[var(--ok)]'}>({cert.daysLeft} дн.)</span>
            </div>
          </div>
          <div className="min-w-0">
            <div className="text-[var(--muted)]">SHA-256 Pin</div>
            <div className="font-mono truncate" title={cert.sha256}>{cert.sha256 || '—'}</div>
          </div>
        </div>
      )}

      {!status?.port80Free && status?.port80Note && (
        <div className="p-2.5 rounded-lg border badge-warn">{status.port80Note}</div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <label className="space-y-1">
          <span className="text-[var(--muted)] block">Домен (A-запись должна указывать на {state.settings.serverHost})</span>
          <input
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="edge.example.com"
            className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
          />
        </label>
        <label className="space-y-1">
          <span className="text-[var(--muted)] block">Email для Let&apos;s Encrypt (опционально)</span>
          <input
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="admin@example.com"
            className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
          />
        </label>
      </div>

      <label className="flex items-start gap-2.5 p-2.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] cursor-pointer">
        <input type="checkbox" className="mt-0.5" checked={applyAsHost} onChange={(e) => setApplyAsHost(e.target.checked)} />
        <span>
          <span className="font-medium block">Сделать домен адресом сервера и SNI для <code>HY2</code> / <code>xHTTP H3</code></span>
          <span className="text-[var(--muted)]">
            <code>VLESS Reality</code> останется на <code>{state.settings.sni}</code> и не затронется.
          </span>
        </span>
      </label>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <button
          disabled={isRunning}
          onClick={async () => {
            try {
              const s = await api.resetSelfSignedCert();
              setStatus(s);
              await reloadState();
              notify('Сброшено на Self-Signed сертификат');
            } catch (err) {
              notify(`Ошибка: ${(err as Error).message}`);
            }
          }}
          className="px-3 py-1.5 rounded-lg border border-[var(--border)] text-[var(--muted)] hover:text-[var(--fg)] disabled:opacity-50"
        >
          Сбросить на Self-Signed
        </button>
        <button
          disabled={isRunning || submitting || !domain.trim()}
          onClick={async () => {
            setSubmitting(true);
            try {
              const s = await api.issueCert({ domain: domain.trim(), email: email.trim(), applyAsHost });
              setStatus(s);
              setPrevJobState(s.jobState);
              notify('Запущен выпуск сертификата Let\'s Encrypt...');
            } catch (err) {
              notify(`Ошибка: ${(err as Error).message}`);
              fetchStatus();
            } finally {
              setSubmitting(false);
            }
          }}
          className="px-4 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-fg)] font-semibold disabled:opacity-50"
        >
          {isRunning ? '⏳ Выпускаю...' : "⚡ Выпустить Let's Encrypt"}
        </button>
      </div>

      {status && (status.logs.length > 0 || status.jobState !== 'idle') && (
        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-[var(--muted)]">Лог выпуска {status.jobDomain ? `(${status.jobDomain})` : ''}</span>
            <span
              className={`px-2 py-0.5 rounded-full border font-mono ${
                status.jobState === 'succeeded'
                  ? 'badge-ok'
                  : status.jobState === 'failed'
                  ? 'badge-err'
                  : 'badge-primary'
              }`}
            >
              {status.jobState}
            </span>
          </div>
          <pre className="rounded-lg bg-[var(--bg)] border border-[var(--border)] p-2.5 font-mono text-[11px] max-h-56 overflow-auto whitespace-pre-wrap break-all">
            {status.logs.join('\n') || 'Ожидание вывода acme.sh...'}
          </pre>
        </div>
      )}
    </div>
  );
}

// ---- ARGOX & SETTINGS TAB ----
function ArgoXTab({
  state,
  setState,
  reloadState,
  notify,
}: {
  state: APIState;
  setState: (s: APIState) => void;
  reloadState: () => Promise<void>;
  notify: (m: string) => void;
}) {
  const [serverHost, setServerHost] = useState(state.settings.serverHost);
  const [argoDomain, setArgoDomain] = useState(state.settings.argoDomain);
  const [preferredCdn, setPreferredCdn] = useState(state.settings.preferredCdn);
  const [sni, setSni] = useState(state.settings.sni);
  const [fingerprint, setFingerprint] = useState(state.settings.fingerprint || 'chrome');
  const [includeLocal, setIncludeLocal] = useState(Boolean(state.settings.includeLocalInbounds));

  useEffect(() => {
    setServerHost(state.settings.serverHost);
    setArgoDomain(state.settings.argoDomain);
    setPreferredCdn(state.settings.preferredCdn);
    setSni(state.settings.sni);
    setFingerprint(state.settings.fingerprint || 'chrome');
    setIncludeLocal(Boolean(state.settings.includeLocalInbounds));
  }, [state.settings]);

  return (
    <div className="space-y-5">
      <CertCard state={state} reloadState={reloadState} notify={notify} />

      <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-4">
        <h2 className="text-sm font-semibold">Настройки сервера и Argo</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
          <label className="space-y-1">
            <span className="text-[var(--muted)] block">Публичный IP / домен VPS</span>
            <input value={serverHost} onChange={(e) => setServerHost(e.target.value)} className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono" />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted)] block">Argo Tunnel домен (опц.)</span>
            <input value={argoDomain} onChange={(e) => setArgoDomain(e.target.value)} placeholder="cx.example.com" className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono" />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted)] block">Preferred CDN</span>
            <input value={preferredCdn} onChange={(e) => setPreferredCdn(e.target.value)} className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono" />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted)] block">SNI по умолчанию</span>
            <input value={sni} onChange={(e) => setSni(e.target.value)} className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono" />
          </label>
          <label className="space-y-1">
            <span className="text-[var(--muted)] block">uTLS Fingerprint</span>
            <select
              value={fingerprint}
              onChange={(e) => setFingerprint(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] font-mono"
            >
              <option value="chrome">chrome</option>
              <option value="firefox">firefox</option>
              <option value="safari">safari</option>
              <option value="ios">ios</option>
              <option value="android">android</option>
              <option value="edge">edge</option>
              <option value="360">360</option>
              <option value="qq">qq</option>
              <option value="random">random</option>
              <option value="randomized">randomized</option>
            </select>
          </label>
        </div>
        <label className="flex items-start gap-2.5 text-xs p-2.5 rounded-lg bg-[var(--bg)] border border-[var(--border)] cursor-pointer">
          <input
            type="checkbox"
            className="mt-0.5"
            checked={includeLocal}
            onChange={(e) => setIncludeLocal(e.target.checked)}
          />
          <span>
            <span className="font-medium block">Включать локальные входы Entry-VPS в подписку (без цепочки)</span>
            <span className="text-[var(--muted)]">
              Если выключено и добавлены внешние Exit-ноды, в <code>Auto-Best</code> / <code>Fallback</code> / <code>Manual</code> попадут прямые Exit-ноды + цепочки (без локального выхода через Entry).
            </span>
          </span>
        </label>
        <div className="flex justify-end">
          <button
            onClick={async () => {
              const s = await api.updateSettings({ serverHost, argoDomain, preferredCdn, sni, fingerprint, includeLocalInbounds: includeLocal });
              setState(s);
              notify('Настройки сохранены');
            }}
            className="px-4 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-fg)] text-xs font-semibold"
          >
            Сохранить настройки
          </button>
        </div>
      </div>

      <div className="rounded-xl bg-[var(--card)] border border-[var(--border)] overflow-x-auto">
        <div className="px-4 py-3 border-b border-[var(--border)] flex items-center justify-between">
          <h3 className="text-sm font-semibold">Проверка изоляции от ArgoX</h3>
          <span className="px-2 py-0.5 rounded-full border badge-ok text-xs">✅ 0 конфликтов</span>
        </div>
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-[var(--border)] text-[var(--muted)]">
              <th className="px-4 py-2.5 font-medium">Ресурс</th>
              <th className="px-4 py-2.5 font-medium">ArgoX</th>
              <th className="px-4 py-2.5 font-medium">ChainX</th>
              <th className="px-4 py-2.5 font-medium">Статус</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border)]">
            {state.argoxAudit.map((row) => (
              <tr key={row.resource}>
                <td className="px-4 py-2.5 font-medium">{row.resource}</td>
                <td className="px-4 py-2.5 font-mono text-[var(--muted)]">{row.argox}</td>
                <td className="px-4 py-2.5 font-mono">{row.chainx}</td>
                <td className="px-4 py-2.5">
                  <span className="px-2 py-0.5 rounded-full border badge-ok">{row.detail}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
