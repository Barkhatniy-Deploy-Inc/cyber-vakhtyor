import { FormEvent, useState } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";

type Message = { role: "user" | "assistant"; content: string };

const gateway = import.meta.env.VITE_GATEWAY_URL ?? "http://127.0.0.1:8000";

async function sendChat(messages: Message[]): Promise<string> {
  const response = await fetch(`${gateway}/v1/chat/completions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ model: "mock", messages }),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data?.detail ?? `Gateway error: ${response.status}`);
  return data.choices?.[0]?.message?.content ?? data.detail ?? "No response";
}

export function ChatApp() {
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent) {
    event.preventDefault();
    const text = input.trim();
    if (!text || busy) return;
    const next = [...messages, { role: "user" as const, content: text }];
    setMessages(next); setInput(""); setError(""); setBusy(true);
    try { setMessages([...next, { role: "assistant", content: await sendChat(next) }]); }
    catch (caught) { setError(caught instanceof Error ? caught.message : "Request failed"); }
    finally { setBusy(false); }
  }

  return <main className="shell">
    <h1>AI Security Gateway</h1><p className="badge">DEMO / MOCK MODE — not a security control</p>
    <section className="messages" aria-live="polite">{messages.map((message, index) => <p key={index} className={message.role}><b>{message.role}:</b> {message.content}</p>)}{busy && <p>assistant: waiting…</p>}{error && <p className="error">{error}</p>}</section>
    <form onSubmit={submit}><input aria-label="Message" value={input} onChange={(event) => setInput(event.target.value)} placeholder="Type a message" disabled={busy} /><button disabled={busy || !input.trim()}>Send</button></form>
  </main>;
}

createRoot(document.getElementById("root")!).render(<ChatApp />);
