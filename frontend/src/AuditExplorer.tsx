import { useEffect, useRef, useState } from "react";
import { GatewayError, gatewayJSON, type Audit, type AuditDetail, type AuditEvent } from "./gateway";

const actionLabels: Record<string, string> = {
  allow: "Разрешено", blocked: "Заблокировано", rate_limited: "Ограничено", masked: "Замаскировано",
};
const pageSize = 25;
const emptyFilters = { search: "", from: "", to: "", action: "", group: "", status: "" };
type Filters = typeof emptyFilters;
type SortKey = "timestamp" | "request_id" | "user_group" | "action" | "response_status" | "terminal_stage" | "policy_version";
const columns: [SortKey, string][] = [
  ["timestamp", "Время (UTC)"], ["request_id", "Запрос"], ["user_group", "Группа"],
  ["response_status", "HTTP"], ["action", "Результат"], ["terminal_stage", "Этап"], ["policy_version", "Политика"],
];

const utcFormat = new Intl.DateTimeFormat("ru-RU", { dateStyle: "short", timeStyle: "medium", timeZone: "UTC" });

export function actionLabel(action?: string) {
  return action && Object.hasOwn(actionLabels, action) ? actionLabels[action] : action || "—";
}

function timeLabel(timestamp?: string) {
  const time = Date.parse(timestamp ?? "");
  return Number.isFinite(time) ? utcFormat.format(time) : "—";
}

function passingFilters(event: AuditEvent, filters: Filters) {
  const time = Date.parse(event.timestamp ?? "");
  if (filters.from && !(time >= Date.parse(filters.from))) return false;
  if (filters.to && !(time <= Date.parse(filters.to))) return false;
  if (filters.action && event.action !== filters.action) return false;
  if (filters.group && event.user_group !== filters.group) return false;
  if (filters.status && event.response_status !== filters.status) return false;
  const query = filters.search.trim().toLocaleLowerCase("ru");
  const modules = Array.isArray(event.modules_triggered) ? event.modules_triggered : [];
  return !query || [
    event.request_id, event.user_id, event.user_group, event.action, actionLabel(event.action), event.response_status,
    event.terminal_stage, event.detector, event.reason, event.rule_id, event.policy_profile, event.policy_version, ...modules,
  ].some((value) => value?.toLocaleLowerCase("ru").includes(query));
}

function compare(left: AuditEvent, right: AuditEvent, key: SortKey) {
  if (key === "timestamp") {
    return (Date.parse(left.timestamp ?? "") || 0) - (Date.parse(right.timestamp ?? "") || 0);
  }
  return (left[key] ?? "").localeCompare(right[key] ?? "", "ru", { numeric: true });
}

function AuditDrawer({ entry, token, onClose, onAuthError }: {
  entry: AuditEvent;
  token: string;
  onClose: () => void;
  onAuthError: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [data, setData] = useState<AuditDetail | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    const element = dialog.current;
    element?.showModal();
    return () => { if (element?.open) element.close(); };
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void gatewayJSON<{ event: AuditDetail }>(`/v1/admin/audit/${encodeURIComponent(entry.id)}`, {
      headers: { "X-Admin-Token": token },
      signal: controller.signal,
    }).then(({ event }) => setData(event)).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      if (failure instanceof GatewayError && [401, 403].includes(failure.status)) {
        onAuthError();
      } else {
        setError(failure instanceof Error ? failure.message : "Не удалось получить детали события.");
      }
    });
    return () => controller.abort();
  }, [entry.id, token, onAuthError]);

  const event = data ?? entry;
  return (
    <dialog className="audit-drawer" ref={dialog} aria-labelledby="audit-drawer-title"
      onCancel={(event) => { event.preventDefault(); onClose(); }}>
      <header className="panel-heading">
        <h2 id="audit-drawer-title">Детали события</h2>
        <button type="button" className="secondary-button" onClick={onClose}>Закрыть</button>
      </header>
      {!data && !error && <p role="status">Загружаем этапы и решения…</p>}
      {error && <p className="error" role="alert">{error}</p>}
      <dl className="audit-detail">
        <div><dt>Запрос</dt><dd><code>{event.request_id || "—"}</code></dd></div>
        <div><dt>Время (UTC)</dt><dd>{event.timestamp || "—"}</dd></div>
        <div><dt>Пользователь</dt><dd>{event.user_id || "—"}</dd></div>
        <div><dt>Группа</dt><dd>{event.user_group || "—"}</dd></div>
        <div><dt>HTTP / результат</dt><dd>{event.response_status || "—"} · {actionLabel(event.action)}</dd></div>
        <div><dt>Политика</dt><dd>{event.policy_profile || "—"}{event.policy_version && ` · v${event.policy_version}`}</dd></div>
        <div><dt>Этап завершения</dt><dd>{event.terminal_stage || "—"}</dd></div>
        <div><dt>Детектор</dt><dd>{event.detector || "—"}</dd></div>
        <div><dt>Причина / правило</dt><dd>{[event.reason, event.rule_id].filter(Boolean).join(" · ") || "—"}</dd></div>
      </dl>
      {data && (
        <>
          <h3>Этапы Gateway</h3>
          {Array.isArray(data.stages) && data.stages.length > 0
            ? <ol className="audit-timeline">
                {data.stages.map(({ stage, status, duration_ms }, index) => (
                  <li key={index}><strong>{stage}</strong> <span>{status} · {duration_ms} мс</span></li>
                ))}
              </ol>
            : <p>Для этого события этапы не записаны.</p>}
          <h3>Решения модулей</h3>
          {Array.isArray(data.decisions) && data.decisions.length > 0
            ? <ul className="audit-timeline">
                {data.decisions.map(({ module, action, reason, rule_id }, index) => (
                  <li key={index}><strong>{module}</strong> <span>{[action, reason, rule_id].filter(Boolean).join(" · ")}</span></li>
                ))}
              </ul>
            : <p>Нет записанных решений модулей.</p>}
        </>
      )}
    </dialog>
  );
}

export function AuditExplorer({ audit, token, onAuthError }: { audit: Audit; token: string; onAuthError: () => void }) {
  const [filters, setFilters] = useState(emptyFilters);
  const [page, setPage] = useState(0);
  const [sort, setSort] = useState<{ key: SortKey; descending: boolean }>({ key: "timestamp", descending: true });
  const [selected, setSelected] = useState<AuditEvent | null>(null);
  const groups = [...new Set(audit.events.flatMap(({ user_group }) => user_group ? [user_group] : []))]
    .sort((left, right) => left.localeCompare(right, "ru", { numeric: true }));
  const filtered = audit.events.filter((event) => passingFilters(event, filters)).sort(
    (left, right) => (sort.descending ? -1 : 1) * compare(left, right, sort.key)
  );
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const currentPage = Math.min(page, pages - 1);
  const rows = filtered.slice(currentPage * pageSize, (currentPage + 1) * pageSize);
  const invalidRange = Boolean(filters.from && filters.to && Date.parse(filters.from) > Date.parse(filters.to));

  function update(field: keyof Filters, value: string) {
    setFilters((current) => ({ ...current, [field]: value }));
    setPage(0);
  }

  if (!audit.redis_available) return <p role="alert" className="error">Журнал аудита недоступен.</p>;

  return (
    <>
      <div className="audit-filters">
        <label className="field audit-search">Поиск по журналу
          <input type="search" value={filters.search} maxLength={160} onChange={(event) => update("search", event.target.value)}
            placeholder="Запрос, пользователь, модуль или причина" />
        </label>
        <label className="field">Группа
          <select value={filters.group} onChange={(event) => update("group", event.target.value)}>
            <option value="">Все группы</option>
            {groups.map((group) => <option key={group}>{group}</option>)}
          </select>
        </label>
        <label className="field">Результат
          <select value={filters.action} onChange={(event) => update("action", event.target.value)}>
            <option value="">Все результаты</option>
            {Object.entries(actionLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
        <label className="field">HTTP-статус
          <input inputMode="numeric" maxLength={3} value={filters.status} onChange={(event) => update("status", event.target.value)}
            placeholder="Например, 403" />
        </label>
        <label className="field">С (местное время)
          <input type="datetime-local" value={filters.from} onChange={(event) => update("from", event.target.value)} />
        </label>
        <label className="field">По (местное время)
          <input type="datetime-local" value={filters.to} onChange={(event) => update("to", event.target.value)} />
        </label>
      </div>
      {invalidRange && <p className="error" role="alert">Начало периода должно быть раньше окончания.</p>}
      <div className="audit-summary">
        <span aria-live="polite">Найдено {filtered.length} из {audit.events.length} загруженных событий.</span>
        <button type="button" className="secondary-button" onClick={() => { setFilters(emptyFilters); setPage(0); }}>Сбросить фильтры</button>
      </div>
      {!rows.length ? <p>{audit.events.length ? "По этим фильтрам событий нет." : "Событий пока нет."}</p> : (
        <>
          <div className="audit-scroll" role="region" aria-label="Таблица аудита">
            <table>
              <thead><tr>
                {columns.map(([key, label]) => (
                  <th key={key} scope="col" aria-sort={sort.key === key ? sort.descending ? "descending" : "ascending" : undefined}>
                    <button type="button" className="sort-button" onClick={() => {
                      setSort({ key, descending: key === sort.key && !sort.descending });
                      setPage(0);
                    }}>{label}{sort.key === key && <span aria-hidden="true">{sort.descending ? " ↓" : " ↑"}</span>}</button>
                  </th>
                ))}
                <th scope="col">Детали</th>
              </tr></thead>
              <tbody>
                {rows.map((event) => (
                  <tr key={event.id}>
                    <td>{timeLabel(event.timestamp)}</td>
                    <td><code>{event.request_id || "—"}</code></td>
                    <td>{event.user_group || "—"}</td>
                    <td>{event.response_status || "—"}</td>
                    <td>{actionLabel(event.action)}</td>
                    <td>{event.terminal_stage || "—"}</td>
                    <td>{event.policy_profile || "—"}{event.policy_version && ` · v${event.policy_version}`}</td>
                    <td><button type="button" className="secondary-button" aria-label={`Детали события ${event.request_id || event.id}`}
                      onClick={() => setSelected(event)}>Открыть</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="audit-summary">
            <span>Страница {currentPage + 1} из {pages}</span>
            <div className="actions">
              <button type="button" className="secondary-button" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Назад</button>
              <button type="button" className="secondary-button" disabled={currentPage + 1 >= pages} onClick={() => setPage(currentPage + 1)}>Далее</button>
            </div>
          </div>
        </>
      )}
      {selected && <AuditDrawer entry={selected} token={token} onClose={() => setSelected(null)} onAuthError={onAuthError} />}
    </>
  );
}
