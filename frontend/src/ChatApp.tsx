import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { Icon, type IconName } from "./Icon";
import cat from "./assets/nyan.webp";

type UserMessage = {
  role: "user";
  content: string;
  attachments: { name: string; text: string }[];
  id: string;
};
type AssistantMessage = { role: "assistant"; content: string; mock: boolean; id: string };
type Message = UserMessage | AssistantMessage;

const prompts: { name: string; icon: IconName; draft: string; attach?: boolean }[] = [
  { name: "Объясни простыми словами", icon: "sparkle", draft: "Объясни простыми словами: " },
  { name: "Напиши код на Python", icon: "code", draft: "Напиши код на Python, который " },
  { name: "Проанализируй файл", icon: "file", draft: "Проанализируй приложенный файл.", attach: true },
  { name: "Дай идеи", icon: "bulb", draft: "Дай идеи для " },
];
const fileTypes = [".txt", ".md", ".csv", ".json", ".log"];
const maxFiles = 3;
const maxFileBytes = 8 * 1024;
const emoji = ["😊", "✨", "🐱", "💜", "👍"];
const frameStars = [[5, 2], [16, 1.5], [42, 3], [65, 1.6], [83, 2.7], [97, 2.1], [8, 98], [27, 97.5], [46, 98.4], [66, 97.8], [89, 98.2], [97, 97]];
const stars = [
  [9, 18], [22, 31], [31, 8], [43, 24], [15, 59], [7, 77], [54, 10], [82, 19],
  [94, 40], [68, 39], [88, 64], [93, 82], [29, 72], [63, 76], [75, 55], [4, 45],
  [7, 9], [13, 32], [18, 21], [22, 54], [27, 14], [32, 42], [37, 56], [41, 9], [44, 34],
  [48, 16], [56, 31], [59, 67], [62, 8], [65, 23], [71, 14], [73, 46], [78, 28], [84, 43],
  [87, 10], [91, 23], [92, 53], [95, 33], [97, 61], [91, 74], [8, 66], [12, 87], [26, 81],
  [42, 86], [65, 58], [82, 86],
];

async function requestReply(messages: Message[]): Promise<{ message: AssistantMessage; securityStatus: string }> {
  const payload = messages.map((message) => {
    const { role, content } = message;
    if (role === "assistant" || !message.attachments.length) return { role, content };
    const attachments = message.attachments.map(({ name, text }) => `Файл: ${name}\n${text}`);
    return { role, content: [content, ...attachments].join("\n\n") };
  });

  let response: Response;
  try {
    response = await fetch("/v1/chat/completions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ messages: payload }),
    });
  } catch {
    throw new Error("Не удалось связаться с Gateway. Попробуйте ещё раз.");
  }
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = data?.error?.message ?? data?.detail;
    throw new Error(typeof detail === "string" ? detail : `Ошибка Gateway (${response.status}).`);
  }
  const content = data?.choices?.[0]?.message?.content;
  if (typeof content !== "string" || !content.trim()) {
    throw new Error("Gateway не вернул ответ.");
  }
  return {
    message: {
      role: "assistant",
      content,
      mock: data.system_fingerprint === "mock",
      id: typeof data.id === "string" ? data.id : crypto.randomUUID(),
    },
    securityStatus: getSecurityStatus(response),
  };
}

function getSecurityStatus(response: Response): string {
  const value = response.headers.get("x-security-action");
  if (value === "masked") return "Данные ответа защищены: обнаруженные сведения замаскированы.";
  if (value === "allow") return "Запрос проверен шлюзом безопасности.";
  return "Ответ получен через шлюз безопасности.";
}

function fileSize(bytes: number) {
  return bytes < 1024 ? `${bytes} Б` : `${(bytes / 1024).toLocaleString("ru", { maximumFractionDigits: 1 })} КБ`;
}

function Starfield({ frame = false }: { frame?: boolean }) {
  return (
    <div className={frame ? "starfield stage-stars" : "starfield"} aria-hidden="true">
      {(frame ? frameStars : stars).map(([left, top], index) => (
        <i key={`${left}-${top}`} className={(frame ? index % 2 === 0 : index < 16) ? "twinkle" : "star-dot"} style={{ left: `${left}%`, top: `${top}%` }} />
      ))}
    </div>
  );
}

export function ChatApp() {
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const [pending, setPending] = useState<UserMessage | null>(null);
  const [error, setError] = useState("");
  const [securityStatus, setSecurityStatus] = useState("");
  const [showEmoji, setShowEmoji] = useState(false);
  const [online, setOnline] = useState(() => navigator.onLine);
  const messageInput = useRef<HTMLInputElement>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const transcript = useRef<HTMLElement>(null);
  const busy = pending !== null;
  const visibleMessages = pending ? [...messages, pending] : messages;

  useEffect(() => {
    const pane = transcript.current;
    if (pane) pane.scrollTop = pane.scrollHeight;
  }, [messages, pending]);

  useEffect(() => {
    const update = () => setOnline(navigator.onLine);
    window.addEventListener("online", update);
    window.addEventListener("offline", update);
    return () => {
      window.removeEventListener("online", update);
      window.removeEventListener("offline", update);
    };
  }, []);

  function choosePrompt(prompt: (typeof prompts)[number]) {
    setInput(prompt.draft);
    messageInput.current?.focus();
    if (prompt.attach && files.length === 0) fileInput.current?.click();
  }

  function selectFiles(event: ChangeEvent<HTMLInputElement>) {
    const selected = Array.from(event.target.files ?? []);
    event.target.value = "";
    if (selected.length === 0) return;

    const valid = selected.every(({ name, size }) =>
      size <= maxFileBytes && fileTypes.some((ext) => name.toLowerCase().endsWith(ext))
    );
    if (!valid) {
      setError("Можно прикрепить текстовые файлы TXT, MD, CSV, JSON или LOG размером до 8 КБ каждый.");
      return;
    }
    const next = [...files];
    for (const file of selected) {
      if (!next.some(({ name }) => name === file.name)) next.push(file);
    }
    if (next.length > maxFiles) {
      setError("К одному сообщению можно прикрепить до трёх файлов.");
      return;
    }
    setFiles(next);
    setError("");
    messageInput.current?.focus();
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const content = input.trim();
    if (!content || busy) return;

    const draft: UserMessage = {
      role: "user",
      content,
      attachments: files.map(({ name }) => ({ name, text: "" })),
      id: crypto.randomUUID(),
    };
    setPending(draft);
    setInput("");
    setError("");
    setShowEmoji(false);

    try {
      const attachments = files.length === 0 ? [] : await Promise.all(files.map(async (file) => {
        try {
          return { name: file.name, text: await file.text() };
        } catch {
          throw new Error(`Не удалось прочитать файл «${file.name}».`);
        }
      }));
      const next: Message[] = [...messages, { ...draft, attachments }];
      const result = await requestReply(next);
      setMessages([...next, result.message]);
      setFiles([]);
      setSecurityStatus(result.securityStatus);
    } catch (caught) {
      setInput(content);
      setError(caught instanceof Error ? caught.message : "Не удалось отправить сообщение.");
    } finally {
      setPending(null);
    }
  }

  return (
    <div className="stage">
      <Starfield frame />
      <main className="chat-window">
        <header className="titlebar">
          <img className="brand-cat" src={cat} alt="" />
          <h1>Nyan.chat</h1>
          <Icon name="star" className="brand-star" />
          <span className="window-controls" aria-hidden="true">
            <Icon name="minus" /><Icon name="square" /><Icon name="close" />
          </span>
        </header>

        <aside className="sidebar">
          <nav aria-label="Разделы">
            <button type="button" className="nav-item current" aria-current="page" onClick={() => messageInput.current?.focus()}>
              <Icon name="chat" /><span>Чат</span>
            </button>
            <button type="button" className="nav-item" onClick={() => fileInput.current?.click()} disabled={busy}>
              <Icon name="folder" /><span>Файлы</span>
            </button>
            <button type="button" className="nav-item" disabled>
              <Icon name="settings" /><span>Настройки</span>
            </button>
            <button type="button" className="nav-item" disabled>
              <Icon name="profile" /><span>Профиль</span>
            </button>
          </nav>
          <div className="sidebar-mascot" aria-hidden="true">
            <Icon name="heart" /><Icon name="heart" /><Icon name="heart" />
            <img src={cat} alt="" />
          </div>
        </aside>

        <section className="chat-pane" aria-label="Чат">
          <Starfield />
          <div className="pane-top">
            <span className="availability" data-online={online} title="Подключение браузера к сети">
              <i /> {online ? "Онлайн" : "Офлайн"}
            </span>
            <a className="gateway-link" href="/docs" target="_blank" rel="noreferrer">
              Безопасность Gateway
            </a>
          </div>
          {visibleMessages.length === 0 ? (
            <div className="welcome">
              <img className="hero-cat" src={cat} alt="" />
              <div className="greeting">
                <h2>Привет!</h2>
                <p>Чем могу помочь? <Icon name="heart" /></p>
              </div>
              <div className="prompts">
                {prompts.map((prompt) => (
                  <button type="button" key={prompt.name} className="prompt" onClick={() => choosePrompt(prompt)}>
                    <Icon name={prompt.icon} /><span>{prompt.name}</span>
                  </button>
                ))}
              </div>
              <p className="demo-note">Mock-ответы предназначены только для демонстрации.</p>
            </div>
          ) : (
            <section className="transcript" ref={transcript} role="log" aria-label="Переписка">
              {visibleMessages.map((message) => (
                <div key={message.id} className={`message ${message.role}`}>
                  <strong>{message.role === "user" ? "Вы" : message.mock ? "Nyan.chat (mock)" : "Nyan.chat"}</strong>
                  <p>{message.content}</p>
                  {message.role === "user" && message.attachments.length > 0 && (
                    <ul className="message-files" aria-label="Вложения">
                      {message.attachments.map(({ name }) => <li key={name}><Icon name="file" /> {name}</li>)}
                    </ul>
                  )}
                </div>
              ))}
              {busy && (
                <p className="waiting" role="status">
                  Ждём ответ от Gateway…
                  <span className="waiting-dots" aria-hidden="true"><i /><i /><i /></span>
                </p>
              )}
            </section>
          )}

          <form className="composer" onSubmit={submit}>
            {error && <p className="error" role="alert">{error}</p>}
            {securityStatus && !error && <p className="security-status" role="status">{securityStatus}</p>}
            {files.length > 0 && (
              <ul className="attachments" aria-label="Прикреплённые файлы">
                {files.map(({ name, size }) => (
                  <li className="attachment" key={name}>
                    <Icon name="file" /><span title={name}>{name}</span><small>{fileSize(size)}</small>
                    <button type="button" className="icon-button" aria-label={`Убрать файл ${name}`} disabled={busy} onClick={() => setFiles(files.filter((file) => file.name !== name))}>
                      <Icon name="close" />
                    </button>
                  </li>
                ))}
              </ul>
            )}
            <input type="file" accept={fileTypes.join(",")} ref={fileInput} multiple hidden onChange={selectFiles} />
            <div className="composer-row">
              <div className="composer-field">
                <button type="button" className="icon-button" aria-label="Прикрепить текстовый файл" disabled={busy} onClick={() => fileInput.current?.click()}>
                  <Icon name="clip" />
                </button>
                <input
                  ref={messageInput}
                  aria-label="Сообщение"
                  value={input}
                  onChange={(event) => setInput(event.target.value)}
                  placeholder="Написать запрос…"
                  readOnly={busy}
                />
                <div className="emoji-control" onKeyDown={(event) => {
                  if (event.key === "Escape") {
                    setShowEmoji(false);
                    messageInput.current?.focus();
                  }
                }}>
                  <button type="button" className="icon-button" aria-label="Добавить эмодзи" aria-expanded={showEmoji} disabled={busy} onClick={() => setShowEmoji(!showEmoji)}>
                    <Icon name="smile" />
                  </button>
                  {showEmoji && (
                    <div className="emoji-picker" aria-label="Эмодзи">
                      {emoji.map((symbol) => (
                        <button className="icon-button" type="button" key={symbol} onClick={() => {
                          setInput(input + symbol);
                          setShowEmoji(false);
                          messageInput.current?.focus();
                        }}>{symbol}</button>
                      ))}
                    </div>
                  )}
                </div>
              </div>
              <button type="submit" className="send-button" aria-label="Отправить" disabled={busy || !input.trim()}>
                <Icon name="send" />
              </button>
            </div>
          </form>
        </section>
      </main>
    </div>
  );
}
