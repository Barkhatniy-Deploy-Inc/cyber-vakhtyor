import { useCallback, useEffect, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { AdminPanel } from "./AdminPanel";
import { ChatApp } from "./ChatApp";
import { GatewayError, policyRequest, profileRequest, type Identity, type ProfileResponse } from "./gateway";
import { Icon } from "./Icon";

type Theme = "system" | "light" | "dark";
type View = "chat" | "profile" | "admin";
type Access = "account" | "admin";
type Account = { key: string; identity: Identity };
const themeKey = "nyan-chat.theme";

function readTheme(): Theme {
  try {
    const value = localStorage.getItem(themeKey);
    return value === "dark" || value === "light" ? value : "system";
  } catch {
    return "system";
  }
}

function AccessDialog({ type, onClose, onSubmit }: {
  type: Access;
  onClose: () => void;
  onSubmit: (credential: string) => Promise<void>;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [credential, setCredential] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const element = dialog.current;
    element?.showModal();
    return () => { if (element?.open) element.close(); };
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !credential.trim()) return;
    setBusy(true);
    setError("");
    try {
      await onSubmit(credential.trim());
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Не удалось проверить доступ.");
    } finally {
      setBusy(false);
    }
  }

  const admin = type === "admin";
  return (
    <dialog
      className="access-dialog"
      ref={dialog}
      aria-labelledby="access-title"
      aria-describedby="access-description"
      onCancel={(event) => {
        event.preventDefault();
        if (!busy) onClose();
      }}
    >
      <form onSubmit={submit}>
        <h2 id="access-title">{admin ? "Вход в администрирование" : "Вход по API-ключу"}</h2>
        <p id="access-description">
          {admin ? "Введите админ-токен Gateway." : "Введите API-ключ, выданный администратором Gateway."}
        </p>
        <label className="field">
          {admin ? "Админ-токен" : "API-ключ"}
          <input type="password" autoFocus autoComplete="off" spellCheck={false} required
            maxLength={admin ? undefined : 512} value={credential} readOnly={busy}
            onChange={(event) => setCredential(event.target.value)} />
        </label>
        {error && <p className="error" role="alert">{error}</p>}
        <div className="actions">
          <button type="button" className="secondary-button" disabled={busy} onClick={onClose}>Отмена</button>
          <button type="submit" className="primary-button" disabled={busy || !credential.trim()}>
            {busy ? "Проверяем…" : "Войти"}
          </button>
        </div>
      </form>
    </dialog>
  );
}

export function App() {
  const [theme, setTheme] = useState<Theme>(readTheme);
  const [view, setView] = useState<View>("chat");
  const [dialog, setDialog] = useState<Access | null>(null);
  const [profile, setProfile] = useState<ProfileResponse | null>(null);
  const [profileError, setProfileError] = useState("");
  const [account, setAccount] = useState<Account | null>(null);
  const [adminToken, setAdminToken] = useState("");
  const [adminError, setAdminError] = useState("");
  const [chatVersion, setChatVersion] = useState(0);
  const [online, setOnline] = useState(() => navigator.onLine);
  const picker = useRef<HTMLInputElement>(null);
  const composer = useRef<HTMLInputElement>(null);

  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem(themeKey, theme); } catch { /* Storage is optional. */ }
  }, [theme]);

  async function refreshProfile() {
    setProfileError("");
    try {
      const result = await profileRequest(account?.key);
      setProfile(result);
      if (account && result.profile) {
        const identity = result.profile;
        setAccount((current) => current?.key === account.key ? { ...current, identity } : current);
      }
    } catch (failure) {
      setProfileError(failure instanceof Error ? failure.message : "Не удалось получить состояние входа.");
    }
  }

  useEffect(() => { void refreshProfile(); }, []);

  useEffect(() => {
    const update = () => setOnline(navigator.onLine);
    window.addEventListener("online", update);
    window.addEventListener("offline", update);
    return () => {
      window.removeEventListener("online", update);
      window.removeEventListener("offline", update);
    };
  }, []);

  async function signIn(credential: string) {
    if (dialog === "admin") {
      try {
        await policyRequest(credential);
      } catch (failure) {
        if (failure instanceof GatewayError && failure.status === 404) {
          throw new Error("Администрирование доступно через локальный адрес фронтенда.");
        }
        throw failure;
      }
      setAdminToken(credential);
      setAdminError("");
    } else {
      const result = await profileRequest(credential);
      if (!result.profile) throw new Error("Вход по API-ключу отключён в Gateway.");
      setProfile(result);
      setProfileError("");
      if (account?.identity.key_id !== result.profile.key_id) {
        setChatVersion((version) => version + 1);
        setAdminToken("");
      }
      setAccount({ key: credential, identity: result.profile });
    }
    setDialog(null);
  }

  function signOut() {
    setAccount(null);
    setAdminToken("");
    setChatVersion((version) => version + 1);
  }

  const revokeAdmin = useCallback(() => {
    setAdminToken("");
    setAdminError("Gateway отклонил административный токен. Войдите снова.");
  }, []);

  const requiresLogin = profile?.auth_required === true && !account;
  const checkingProfile = !profile && !profileError;
  const title = { chat: "Ассистент", profile: "Профиль", admin: "Администрирование" }[view];

  return (
    <div className="workspace">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark"><Icon name="shield" /></span>
          <div><p>Nyan.chat</p><span className="brand-product">AI Security Gateway</span></div>
        </div>
        <nav aria-label="Рабочее пространство">
          <button type="button" className={view === "chat" ? "nav-item current" : "nav-item"} aria-current={view === "chat" ? "page" : undefined} onClick={() => {
            setView("chat");
            if (view === "chat") composer.current?.focus();
          }}><Icon name="chat" /><span>Чат</span></button>
          <button type="button" className="nav-item" title="Прикрепить текстовый файл" disabled={view !== "chat" || requiresLogin || checkingProfile} onClick={() => picker.current?.click()}>
            <Icon name="folder" /><span>Файлы</span>
          </button>
          <button type="button" className={view === "profile" ? "nav-item current" : "nav-item"} aria-current={view === "profile" ? "page" : undefined} onClick={() => setView("profile")}>
            <Icon name="profile" /><span>Профиль</span>
          </button>
          <button type="button" className={view === "admin" ? "nav-item current" : "nav-item"} aria-current={view === "admin" ? "page" : undefined} onClick={() => setView("admin")}>
            <Icon name="settings" /><span>Администрирование</span>
          </button>
        </nav>
      </aside>
      <main className="workarea">
        <header className="workarea-header">
          <h1>{title}</h1>
          <div className="workarea-status">
            <label className="theme-control">
              Тема
              <select value={theme} onChange={(event) => setTheme(event.target.value as Theme)}>
                <option value="system">Системная</option>
                <option value="light">Светлая</option>
                <option value="dark">Тёмная</option>
              </select>
            </label>
            {view === "chat" && <span className="demo-badge">Деморежим</span>}
            <span className="availability" data-online={online} title="Подключение браузера к сети"><i /> {online ? "В сети" : "Нет сети"}</span>
          </div>
        </header>
        <div className="chat-view" hidden={view !== "chat" || requiresLogin || checkingProfile}>
          <ChatApp key={chatVersion} apiKey={account?.key} pickerRef={picker} composerRef={composer}
            onAuthRequired={() => {
              setProfile({ auth_required: true, profile: null });
              setAccount(null);
              setAdminToken("");
              setDialog("account");
            }} />
        </div>
        {view === "chat" && checkingProfile && <div className="console-view"><p role="status">Проверяем доступ к Gateway…</p></div>}
        {view === "chat" && requiresLogin && (
          <section className="console-view">
            <div className="panel access-panel">
              <h2>Войдите, чтобы продолжить</h2>
              <p>Для отправки сообщений в этом Gateway требуется API-ключ.</p>
              <button type="button" className="primary-button" onClick={() => setDialog("account")}>Войти по API-ключу</button>
            </div>
          </section>
        )}
        {view === "profile" && (
          <section className="console-view">
            <div className="panel">
              <h2>Доступ к чату</h2>
              {profileError && <p className="error" role="alert">{profileError}</p>}
              <dl className="profile-details">
                <div><dt>Режим входа</dt><dd>{profile ? profile.auth_required ? "API-ключ" : "Гостевой доступ" : "Не проверен"}</dd></div>
                <div><dt>Группа API-ключа</dt><dd>{account?.identity.user_group ?? "—"}</dd></div>
                <div><dt>Действующая политика</dt><dd>{account?.identity.policy_group ?? "—"}</dd></div>
                <div><dt>Идентификатор ключа</dt><dd>{account ? <code>{account.identity.key_id}</code> : "—"}</dd></div>
              </dl>
              <p>Группу назначает Gateway. Смена ключа и выход очищают переписку в этой вкладке.</p>
              <div className="actions">
                {(account || profileError) && <button type="button" className="secondary-button" onClick={() => void refreshProfile()}>Обновить профиль</button>}
                {profile?.auth_required !== false && <button type="button" className="primary-button" onClick={() => setDialog("account")}>{account ? "Сменить ключ" : "Войти по API-ключу"}</button>}
                {account && <button type="button" className="secondary-button" onClick={signOut}>Выйти</button>}
              </div>
            </div>
          </section>
        )}
        {view === "admin" && (
          adminToken
            ? <AdminPanel token={adminToken} onSignOut={() => setAdminToken("")} onAuthError={revokeAdmin} />
            : <section className="console-view">
                <div className="panel access-panel">
                  <h2>Административный доступ</h2>
                  <p>Используйте админ-токен Gateway, чтобы открыть дашборд, журнал и групповые политики.</p>
                  {adminError && <p className="error" role="alert">{adminError}</p>}
                  <button type="button" className="primary-button" onClick={() => setDialog("admin")}>Войти в администрирование</button>
                </div>
              </section>
        )}
      </main>
      {dialog && <AccessDialog type={dialog} onClose={() => setDialog(null)} onSubmit={signIn} />}
    </div>
  );
}
