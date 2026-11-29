import { useEffect, useState, type FormEvent } from "react";
import { AuditExplorer, actionLabel } from "./AuditExplorer";
import { gatewayJSON, GatewayError, policyRequest, type Audit, type AuditEvent, type Policies, type Policy } from "./gateway";

const auditLimit = 500;
const groupPattern = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const modules = [
  ["prompt_filter", "Фильтр запросов"],
  ["pii_masking", "Маскирование данных"],
  ["rate_limit", "Лимит запросов"],
  ["semantic_cache", "Семантический кеш"],
  ["url_verifier", "Проверка ссылок"],
  ["topic_rails", "Ограничения по темам"],
] as const;
const numericFields = [
  ["rate_limit", "requests_per_minute", "Запросов в минуту"],
  ["semantic_cache", "ttl_seconds", "TTL кеша, секунды"],
] as const;

function record(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function editablePolicy(policy: Policy | undefined) {
  if (!policy) return {};
  const { profile_id: _id, version: _version, ...content } = policy;
  return content;
}

function policyChanges(base: Record<string, unknown>, draft: Record<string, unknown>): Record<string, unknown> {
  const changes: [string, unknown][] = [];
  for (const [name, value] of Object.entries(draft)) {
    if (name === "profile_id" || name === "version") continue;
    const previous = record(base[name]);
    const section = record(value);
    if (previous && section) {
      const fields = Object.entries(section).filter(([key, next]) =>
        JSON.stringify(previous[key]) !== JSON.stringify(next)
      );
      if (fields.length) changes.push([name, Object.fromEntries(fields)]);
    } else if (JSON.stringify(base[name]) !== JSON.stringify(value)) {
      changes.push([name, value]);
    }
  }
  return Object.fromEntries(changes);
}

function PolicyEditor({ groups, token, onSaved, onAuthError }: {
  groups: Policies["groups"];
  token: string;
  onSaved: (policy: Policy) => void;
  onAuthError: () => void;
}) {
  const [selected, setSelected] = useState(() => Object.keys(groups)[0] ?? "");
  const [newGroup, setNewGroup] = useState("");
  const [base, setBase] = useState(() => editablePolicy(groups[selected]));
  const [draft, setDraft] = useState(() => JSON.stringify(base, null, 2));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  let parsed: Record<string, unknown> | null = null;
  try { parsed = record(JSON.parse(draft)); } catch { /* Keep the invalid draft editable. */ }

  function choose(group: string, policy = groups[group]) {
    const content = editablePolicy(policy);
    setSelected(group);
    setNewGroup("");
    setBase(content);
    setDraft(JSON.stringify(content, null, 2));
    setError("");
    setNotice("");
  }

  function updateField(section: string, field: string, value: unknown) {
    setDraft(JSON.stringify({ ...parsed, [section]: { ...record(parsed?.[section]), [field]: value } }, null, 2));
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const group = selected || newGroup.trim();
    setNotice("");
    if (!groupPattern.test(group) || (!selected && Object.hasOwn(groups, group))) {
      setError("Укажите уникальный идентификатор из строчных латинских букв, цифр, дефисов или подчёркиваний (до 64 знаков).");
      return;
    }
    if (!parsed) {
      setError("Введите корректный JSON-объект с параметрами политики.");
      return;
    }
    const changes = policyChanges(base, parsed);
    if (selected && !Object.keys(changes).length) {
      setError("Укажите параметры, которые нужно изменить.");
      return;
    }

    setBusy(true);
    setError("");
    try {
      const result = await gatewayJSON<{ profile: Policy }>(`/v1/admin/policies/${encodeURIComponent(group)}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Admin-Token": token },
        body: JSON.stringify(changes),
      });
      onSaved(result.profile);
      choose(group, result.profile);
      setNotice(`Сохранена версия ${result.profile.version}.`);
    } catch (failure) {
      if (failure instanceof GatewayError && [401, 403].includes(failure.status)) onAuthError();
      else setError(failure instanceof Error ? failure.message : "Не удалось сохранить политику.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="policy-layout">
      <aside className="panel group-list" aria-label="Группы">
        <h3>Группы</h3>
        {Object.values(groups).map((policy) => (
          <button type="button" key={policy.profile_id} className="group-option" aria-pressed={selected === policy.profile_id}
            disabled={busy} onClick={() => choose(policy.profile_id)}>
            <span>{policy.profile_id}</span><small>v{policy.version}</small>
          </button>
        ))}
        <button type="button" className="secondary-button" disabled={busy} onClick={() => choose("")}>Новая группа</button>
      </aside>
      <form className="panel policy-form" onSubmit={save}>
        <div className="panel-heading">
          <h3>{selected || "Новая группа"}</h3>
          {selected && <span className="neutral-badge">Версия {groups[selected]?.version}</span>}
        </div>
        {!selected && (
          <label className="field">Идентификатор группы
            <input value={newGroup} onChange={(event) => setNewGroup(event.target.value)} maxLength={64} required readOnly={busy} />
          </label>
        )}
        {selected && (
          <div className="module-options">
            {modules.map(([name, label]) => {
              const section = record(parsed?.[name]);
              return (
                <label key={name}>
                  <input type="checkbox" checked={section?.enabled === true} disabled={busy || !section}
                    onChange={(event) => updateField(name, "enabled", event.target.checked)} />
                  {label}
                </label>
              );
            })}
          </div>
        )}
        {selected && (
          <div className="policy-fields">
            {numericFields.map(([section, field, label]) => {
              const value = record(parsed?.[section])?.[field];
              if (typeof value !== "number" && value !== "") return null;
              return (
                <label className="field" key={field}>{label}
                  <input type="number" min={1} step={1} required readOnly={busy} value={value}
                    onChange={(event) => updateField(section, field, event.target.value === "" ? "" : event.target.valueAsNumber)} />
                </label>
              );
            })}
          </div>
        )}
        <label className="field">Параметры политики (JSON)
          <textarea value={draft} onChange={(event) => setDraft(event.target.value)} readOnly={busy} spellCheck={false} rows={14} />
        </label>
        {!selected && <p>Пустой объект создаёт группу с параметрами Gateway по умолчанию.</p>}
        {error && <p className="error" role="alert">{error}</p>}
        {notice && <p className="success" role="status">{notice}</p>}
        <button type="submit" className="primary-button" disabled={busy}>{busy ? "Сохраняем…" : "Сохранить политику"}</button>
      </form>
    </div>
  );
}

function countBy(events: AuditEvent[], field: "action" | "user_group") {
  const counts = new Map<string, number>();
  for (const event of events) {
    const value = event[field] || "—";
    counts.set(value, (counts.get(value) ?? 0) + 1);
  }
  return Array.from(counts).sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0]));
}

function Breakdown({ title, counts, total }: { title: string; counts: [string, number][]; total: number }) {
  return (
    <section className="panel breakdown">
      <h3>{title}</h3>
      {counts.length === 0 && <p>Зафиксированных событий пока нет.</p>}
      {counts.map(([label, count]) => (
        <div className="breakdown-row" key={label}>
          <span>{label}</span><span>{count}</span><progress max={total} value={count} aria-label={label} />
        </div>
      ))}
    </section>
  );
}

export function AdminPanel({ token, onSignOut, onAuthError }: {
  token: string;
  onSignOut: () => void;
  onAuthError: () => void;
}) {
  const [tab, setTab] = useState<"overview" | "audit" | "policies">("overview");
  const [revision, setRevision] = useState(0);
  const [period, setPeriod] = useState("all");
  const [policies, setPolicies] = useState<Policies | null>(null);
  const [audit, setAudit] = useState<Audit | null>(null);
  const [policyError, setPolicyError] = useState("");
  const [auditError, setAuditError] = useState("");
  const [busy, setBusy] = useState(true);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    setBusy(true);
    setPolicyError("");
    setAuditError("");
    void Promise.allSettled([
      policyRequest(token, signal),
      gatewayJSON<Audit>(`/v1/admin/audit?limit=${auditLimit}`, { headers: { "X-Admin-Token": token }, signal }),
    ]).then(([policyResult, auditResult]) => {
      if (signal.aborted) return;
      if ([policyResult, auditResult].some((result) => result.status === "rejected"
        && result.reason instanceof GatewayError && [401, 403].includes(result.reason.status))) {
        onAuthError();
        return;
      }
      if (policyResult.status === "fulfilled") setPolicies(policyResult.value);
      else {
        setPolicies(null);
        setPolicyError(policyResult.reason.message);
      }
      if (auditResult.status === "fulfilled") setAudit(auditResult.value);
      else {
        setAudit(null);
        setAuditError(auditResult.reason.message);
      }
      setBusy(false);
    });
    return () => controller.abort();
  }, [token, revision, onAuthError]);

  const events = audit?.redis_available ? audit.events : [];
  const cutoff = period === "all" ? null : Date.now() - Number(period) * 3_600_000;
  const overview = cutoff === null ? events : events.filter((event) => Date.parse(event.timestamp ?? "") >= cutoff);
  const statusKnown = overview.filter(({ response_status }) => Boolean(response_status));
  const tabs = [["overview", "Обзор"], ["audit", "Журнал"], ["policies", "Политики"]] as const;
  return (
    <section className="console-view admin-view">
      <header className="admin-toolbar">
        <nav aria-label="Административные разделы">
          {tabs.map(([name, label]) => (
            <button key={name} type="button" className="nav-tab" aria-current={tab === name ? "page" : undefined} onClick={() => setTab(name)}>{label}</button>
          ))}
        </nav>
        <div className="actions">
          <button type="button" className="secondary-button" disabled={busy} onClick={() => setRevision((value) => value + 1)}>Обновить</button>
          <button type="button" className="secondary-button" onClick={onSignOut}>Выйти из админки</button>
        </div>
      </header>
      {busy && <p role="status">Загружаем данные Gateway…</p>}
      {tab === "overview" && (
        <section aria-label="Обзор Gateway">
          <div className="panel-heading">
            <h2>Обзор Gateway</h2>
            <label className="theme-control">Период
              <select value={period} onChange={(event) => setPeriod(event.target.value)}>
                <option value="all">Вся выборка</option>
                <option value="24">24 часа</option>
                <option value="168">7 дней</option>
              </select>
            </label>
          </div>
          <p className="console-description">До {auditLimit} последних событий Redis. Период уточняет эту выборку.</p>
          {(auditError || policyError) && <p className="error" role="alert">{[auditError, policyError].filter(Boolean).join(" · ")}</p>}
          <dl className="metric-grid metric-grid-wide">
            <div className="panel"><dt>Запросы в выборке</dt><dd>{audit?.redis_available ? overview.length : "—"}</dd></div>
            <div className="panel"><dt>Блокировки</dt><dd>{audit?.redis_available ? overview.filter(({ action }) => action === "blocked").length : "—"}</dd></div>
            <div className="panel"><dt>Лимит запросов</dt><dd>{audit?.redis_available ? overview.filter(({ action }) => action === "rate_limited").length : "—"}</dd></div>
            <div className="panel"><dt>Ошибки HTTP 5xx</dt><dd>{audit?.redis_available && (!overview.length || statusKnown.length) ? statusKnown.filter(({ response_status }) => Number(response_status) >= 500).length : "—"}</dd></div>
            <div className="panel"><dt>Журнал Redis</dt><dd className="metric-text">{audit?.redis_available ? "Доступен" : audit || auditError ? "Недоступен" : "—"}</dd></div>
            <div className="panel"><dt>Групповые политики</dt><dd>{policies?.count ?? "—"}</dd></div>
          </dl>
          {statusKnown.length < overview.length && <p className="console-description">HTTP-статус записан для {statusKnown.length} из {overview.length} событий периода.</p>}
          {audit?.redis_available && (
            <div className="breakdown-grid">
              <Breakdown title="По действиям" total={overview.length}
                counts={countBy(overview, "action").map(([action, count]) => [actionLabel(action), count])} />
              <Breakdown title="По группам" total={overview.length} counts={countBy(overview, "user_group")} />
            </div>
          )}
          {audit?.redis_available === false && <p className="error" role="alert">Журнал аудита недоступен.</p>}
        </section>
      )}
      {tab === "audit" && (
        <section className="panel audit-panel">
          <h2>Журнал аудита</h2>
          {auditError && <p className="error" role="alert">{auditError}</p>}
          {audit && <AuditExplorer audit={audit} token={token} onAuthError={onAuthError} />}
        </section>
      )}
      <section hidden={tab !== "policies"}>
        <h2>Групповые политики</h2>
        {policyError && <p className="error" role="alert">{policyError}</p>}
        {policies && (
          <PolicyEditor groups={policies.groups} token={token} onAuthError={onAuthError}
            onSaved={(policy) => setPolicies((current) => {
              if (!current) return current;
              const groups = { ...current.groups, [policy.profile_id]: policy };
              return { count: Object.keys(groups).length, groups };
            })} />
        )}
      </section>
    </section>
  );
}
