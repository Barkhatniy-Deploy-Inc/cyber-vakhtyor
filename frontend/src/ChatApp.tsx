import { useEffect, useRef, useState, type ChangeEvent, type FormEvent, type RefObject } from "react";
import { Icon, type IconName } from "./Icon";
import { GatewayError } from "./gateway";

type UserMessage = {
  role: "user";
  content: string;
  attachments: { name: string; text: string }[];
  id: string;
};
type AssistantMessage = { role: "assistant"; content: string; mock: boolean; id: string };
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

async function requestReply(messages: Message[], apiKey?: string): Promise<{
  message: AssistantMessage;
  securityStatus: string;
}> {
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
      headers: { "Content-Type": "application/json", ...(apiKey ? { "X-API-Key": apiKey } : {}) },
      body: JSON.stringify({ messages: payload }),
    });
  } catch {
    throw new Error("Не удалось связаться с Gateway. Попробуйте ещё раз.");
  }
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = data?.error?.message ?? data?.detail?.message ?? data?.detail;
    throw new GatewayError(response.status, typeof detail === "string" ? detail : `Ошибка Gateway (${response.status}).`);
  }
  const content = data?.choices?.[0]?.message?.content;
  if (typeof content !== "string" || !content.trim()) {
    throw new Error("Gateway не вернул ответ.");
  }
  const securityAction = response.headers.get("x-security-action");
  const securityStatus = securityAction === "masked"
    ? "Данные ответа замаскированы шлюзом безопасности."
    : securityAction === "allow"
      ? "Запрос проверен шлюзом безопасности."
      : "Ответ получен через шлюз безопасности.";
  return {
    message: {
      role: "assistant",
      content,
      mock: data.system_fingerprint === "mock",
      id: typeof data.id === "string" ? data.id : crypto.randomUUID(),
    },
    securityStatus,
  };
}

function fileSize(bytes: number) {
  return bytes < 1024 ? `${bytes} Б` : `${(bytes / 1024).toLocaleString("ru", { maximumFractionDigits: 1 })} КБ`;
}

type ChatProps = {
  apiKey?: string;
  pickerRef?: RefObject<HTMLInputElement | null>;
  composerRef?: RefObject<HTMLInputElement | null>;
  onAuthRequired?: () => void;
};

export function ChatApp({ apiKey, pickerRef, composerRef, onAuthRequired }: ChatProps = {}) {
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const [pending, setPending] = useState<UserMessage | null>(null);
  const [error, setError] = useState("");
  const [securityStatus, setSecurityStatus] = useState("");
  const [showEmoji, setShowEmoji] = useState(false);
  const localComposer = useRef<HTMLInputElement>(null);
  const localPicker = useRef<HTMLInputElement>(null);
  const messageInput = composerRef ?? localComposer;
  const fileInput = pickerRef ?? localPicker;
  const transcript = useRef<HTMLElement>(null);
  const busy = pending !== null;
  const visibleMessages = pending ? [...messages, pending] : messages;

  useEffect(() => {
    const pane = transcript.current;
    if (pane) pane.scrollTop = pane.scrollHeight;
  }, [messages, pending]);

  function choosePrompt(prompt: (typeof prompts)[number]) {
    setInput(prompt.draft);
    messageInput.current?.focus();
    if (prompt.attach && files.length === 0) fileInput.current?.click();
  }

  function selectFiles(event: ChangeEvent<HTMLInputElement>) {
    const selected = Array.from(event.target.files ?? []);
    event.target.value = "";
    if (busy || selected.length === 0) return;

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
      const result = await requestReply(next, apiKey);
      setMessages([...next, result.message]);
      setFiles([]);
      setSecurityStatus(result.securityStatus);
    } catch (caught) {
      setInput(content);
      setError(caught instanceof Error ? caught.message : "Не удалось отправить сообщение.");
      if (caught instanceof GatewayError && caught.status === 401) onAuthRequired?.();
    } finally {
      setPending(null);
    }
  }

  return (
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
          {visibleMessages.map((message) => (
            <div key={message.id} className={`message ${message.role}`}>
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
        <input type="file" accept={fileTypes.join(",")} ref={fileInput} multiple hidden disabled={busy} onChange={selectFiles} />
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
  );
}
