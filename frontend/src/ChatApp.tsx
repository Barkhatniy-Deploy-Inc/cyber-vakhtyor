import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { Icon, type IconName } from "./Icon";

type UserMessage = {
  role: "user";
  content: string;
  attachments: { name: string; text: string }[];
};
type AssistantMessage = { role: "assistant"; content: string; mock: boolean };
type Message = UserMessage | AssistantMessage;

const prompts: { name: string; icon: IconName; draft: string; attach?: boolean }[] = [
  { name: "Объясни простыми словами", icon: "text", draft: "Объясни простыми словами: " },
  { name: "Напиши код на Python", icon: "code", draft: "Напиши код на Python, который " },
  { name: "Проанализируй файл", icon: "file", draft: "Проанализируй приложенный файл.", attach: true },
  { name: "Дай идеи", icon: "bulb", draft: "Дай идеи для " },
];
const fileTypes = [".txt", ".md", ".csv", ".json", ".log"];
const maxFiles = 3;
const maxFileBytes = 8 * 1024;
const emoji = ["😊", "✨", "🐱", "💜", "👍"];

async function requestReply(messages: Message[]): Promise<AssistantMessage> {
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
  return { role: "assistant", content, mock: data.system_fingerprint === "mock" };
}

function fileSize(bytes: number) {
  return bytes < 1024 ? `${bytes} Б` : `${(bytes / 1024).toLocaleString("ru", { maximumFractionDigits: 1 })} КБ`;
}

export function ChatApp() {
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const [pending, setPending] = useState<UserMessage | null>(null);
  const [error, setError] = useState("");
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
      const reply = await requestReply(next);
      setMessages([...next, reply]);
      setFiles([]);
    } catch (caught) {
      setInput(content);
      setError(caught instanceof Error ? caught.message : "Не удалось отправить сообщение.");
    } finally {
      setPending(null);
    }
  }

  return (
    <div className="workspace">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark"><Icon name="shield" /></span>
          <div>
            <p>Nyan.chat</p>
            <span className="brand-product">AI Security Gateway</span>
          </div>
        </div>
        <nav aria-label="Рабочее пространство">
          <button type="button" className="nav-item current" aria-current="page" onClick={() => messageInput.current?.focus()}>
            <Icon name="chat" /><span>Чат</span>
          </button>
          <button type="button" className="nav-item" aria-label="Файлы" title="Прикрепить текстовый файл" onClick={() => fileInput.current?.click()} disabled={busy}>
            <Icon name="folder" /><span>Файлы</span>
          </button>
        </nav>
      </aside>
      <main className="workarea">
        <header className="workarea-header">
          <h1>Ассистент</h1>
          <div className="workarea-status">
            <span className="demo-badge">Деморежим</span>
            <span className="availability" data-online={online} title="Подключение браузера к сети">
              <i /> {online ? "В сети" : "Нет сети"}
            </span>
          </div>
        </header>
        <section className="chat-pane" aria-label="Чат">
          {visibleMessages.length === 0 ? (
            <div className="welcome">
              <div className="welcome-content">
                <div className="welcome-mark"><Icon name="chat" /></div>
                <h2>Чем могу помочь?</h2>
                <p>Задайте вопрос или прикрепите текстовый файл для анализа.</p>
                <section className="examples" aria-labelledby="examples-title">
                  <h3 id="examples-title">Примеры запросов</h3>
                  <div className="prompts">
                    {prompts.map((prompt) => (
                      <button type="button" key={prompt.name} className="prompt" onClick={() => choosePrompt(prompt)}>
                        <span className="prompt-icon"><Icon name={prompt.icon} /></span>
                        <span>{prompt.name}</span>
                        <Icon name="chevron" className="prompt-arrow" />
                      </button>
                    ))}
                  </div>
                </section>
              </div>
            </div>
          ) : (
            <section className="transcript" ref={transcript} role="log" aria-label="Переписка">
              {visibleMessages.map((message, index) => (
                <div key={index} className={`message ${message.role}`}>
                  <div className="message-author">
                    <strong>{message.role === "user" ? "Вы" : "Nyan.chat"}</strong>
                    {message.role === "assistant" && message.mock && <span className="demo-badge">Демо-ответ</span>}
                  </div>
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
                  placeholder="Введите сообщение…"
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
                <span>Отправить</span>
                <Icon name="send" />
              </button>
            </div>
            <p className="composer-note">Тестовые ответы помечаются как «Демо-ответ».</p>
          </form>
        </section>
      </main>
    </div>
  );
}
