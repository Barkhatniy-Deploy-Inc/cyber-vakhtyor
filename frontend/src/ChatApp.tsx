import { useState, type FormEvent } from "react";

type Message = { role: "user"; content: string } | {
  role: "assistant";
  content: string;
  mock: boolean;
};

async function requestReply(messages: Message[]): Promise<Message> {
  let response: Response;
  try {
    response = await fetch("/v1/chat/completions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ messages: messages.map(({ role, content }) => ({ role, content })) }),
    });
  } catch {
    throw new Error("Could not reach the Gateway. Try again.");
  }

  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = data?.error?.message ?? data?.detail;
    throw new Error(typeof detail === "string" ? detail : `Gateway request failed (${response.status}).`);
  }

  const content = data?.choices?.[0]?.message?.content;
  if (typeof content !== "string" || !content.trim()) {
    throw new Error("The Gateway returned no chat reply.");
  }

  return { role: "assistant", content, mock: data.system_fingerprint === "mock" };
}

export function ChatApp() {
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [pending, setPending] = useState<Message | null>(null);
  const [error, setError] = useState("");
  const busy = pending !== null;
  const visibleMessages = pending ? [...messages, pending] : messages;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const content = input.trim();
    if (!content || busy) return;

    const message = { role: "user" as const, content };
    const next = [...messages, message];
    setPending(message);
    setInput("");
    setError("");

    try {
      const reply = await requestReply(next);
      setMessages([...next, reply]);
    } catch (caught) {
      setInput(content);
      setError(caught instanceof Error ? caught.message : "Gateway request failed.");
    } finally {
      setPending(null);
    }
  }

  return (
    <main className="shell">
      <h1>AI Security Gateway</h1>
      <p className="badge">Demo chat · Mock replies are for demonstration only.</p>
      <section className="messages" aria-label="Conversation" role="log">
        {visibleMessages.map((message, index) => (
          <p key={index} className={message.role}>
            <strong>{message.role === "user" ? "You" : message.mock ? "Assistant (mock)" : "Assistant"}:</strong>{" "}
            {message.content}
          </p>
        ))}
      </section>
      {busy && <p role="status">Waiting for the Gateway…</p>}
      {error && <p className="error" role="alert">{error}</p>}
      <form onSubmit={submit}>
        <input
          aria-label="Message"
          value={input}
          onChange={(event) => setInput(event.target.value)}
          placeholder="Type a message"
          readOnly={busy}
        />
        <button type="submit" disabled={busy || !input.trim()}>Send</button>
      </form>
    </main>
  );
}
