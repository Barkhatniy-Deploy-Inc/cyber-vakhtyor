import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { ChatApp } from "../src/ChatApp";

const fetchChat = vi.fn<typeof fetch>();

beforeEach(() => {
  fetchChat.mockReset();
  vi.stubGlobal("fetch", fetchChat);
  render(<ChatApp />);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function send(content: string) {
  fireEvent.change(screen.getByRole("textbox", { name: "Сообщение" }), { target: { value: content } });
  fireEvent.click(screen.getByRole("button", { name: "Отправить" }));
}

function reply(content: string, mock = false) {
  return Response.json({
    id: `chat-${content}`,
    choices: [{ message: { role: "assistant", content } }],
    system_fingerprint: mock ? "mock" : "provider",
  }, { headers: { "X-Security-Action": "allow" } });
}

test("sends turns to the Gateway with only the chat payload and renders the replies", async () => {
  fetchChat.mockResolvedValueOnce(reply("First answer")).mockResolvedValueOnce(reply("Second answer"));

  send("  First question  ");

  expect(await screen.findByText("First answer")).toBeTruthy();
  expect(await screen.findByText("Запрос проверен шлюзом безопасности.")).toBeTruthy();
  expect(screen.getByText("First question")).toBeTruthy();
  expect(fetchChat).toHaveBeenNthCalledWith(1, "/v1/chat/completions", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ messages: [{ role: "user", content: "First question" }] }),
  });

  send("Follow-up");

  expect(await screen.findByText("Second answer")).toBeTruthy();
  expect(JSON.parse(String(fetchChat.mock.calls[1][1]?.body))).toEqual({
    messages: [
      { role: "user", content: "First question" },
      { role: "assistant", content: "First answer" },
      { role: "user", content: "Follow-up" },
    ],
  });
});

test("rejects empty and whitespace-only submissions", () => {
  send("");
  send("   ");
  const button = screen.getByRole<HTMLButtonElement>("button", { name: "Отправить" });
  expect(button.disabled).toBe(true);
  fireEvent.submit(button.form!);
  expect(fetchChat).not.toHaveBeenCalled();
});

test("shows a loading status and disables sending until the reply arrives", async () => {
  let resolveRequest!: (response: Response) => void;
  fetchChat.mockReturnValue(new Promise((resolve) => { resolveRequest = resolve; }));

  send("Are you there?");

  const status = screen.getByRole("status");
  expect(status.textContent).toContain("Ждём ответ от Gateway");
  expect(status.querySelector(".waiting-dots")?.getAttribute("aria-hidden")).toBe("true");
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Отправить" }).disabled).toBe(true);
  expect(screen.getByText("Are you there?")).toBeTruthy();

  resolveRequest(reply("Yes"));

  expect(await screen.findByText("Yes")).toBeTruthy();
  expect(screen.queryByText("Ждём ответ от Gateway")).toBeNull();
});

test("shows network errors and restores the message for retry", async () => {
  fetchChat.mockRejectedValueOnce(new TypeError("Failed to fetch")).mockResolvedValueOnce(reply("Recovered"));
  send("Try this message");

  expect((await screen.findByRole("alert")).textContent).toContain("Не удалось связаться с Gateway");
  expect(screen.getByRole<HTMLInputElement>("textbox").value).toBe("Try this message");
  fireEvent.click(screen.getByRole("button", { name: "Отправить" }));

  expect(await screen.findByText("Recovered")).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(fetchChat.mock.calls[1][1]?.body).toEqual(fetchChat.mock.calls[0][1]?.body);
});

test("uses the verified API key and requests sign-in if the Gateway rejects it", async () => {
  cleanup();
  const onAuthRequired = vi.fn();
  render(<ChatApp apiKey="chat-test-key" onAuthRequired={onAuthRequired} />);
  fetchChat.mockResolvedValueOnce(Response.json(
    { detail: { message: "Missing or invalid API key" } },
    { status: 401 },
  ));

  send("Test sign-in");

  expect((await screen.findByRole("alert")).textContent).toBe("Missing or invalid API key");
  expect(fetchChat.mock.calls[0][1]?.headers).toEqual({
    "Content-Type": "application/json",
    "X-API-Key": "chat-test-key",
  });
  expect(onAuthRequired).toHaveBeenCalledOnce();
});

test("shows the Gateway's upstream error without rendering an assistant reply", async () => {
  fetchChat.mockResolvedValueOnce(Response.json(
    { error: { message: "Upstream LLM request timed out" } },
    { status: 504 },
  ));

  send("A question");

  expect((await screen.findByRole("alert")).textContent).toBe("Upstream LLM request timed out");
  expect(screen.queryByRole("log")).toBeNull();
  expect(screen.queryByRole("status")).toBeNull();
});

test("shows an error for a response without chat content", async () => {
  fetchChat.mockResolvedValueOnce(Response.json({ choices: [] }));

  send("A question");

  expect((await screen.findByRole("alert")).textContent).toBe("Gateway не вернул ответ.");
});

test("labels a mock reply as part of the demo", async () => {
  fetchChat.mockResolvedValueOnce(reply("Mock answer", true));

  expect(screen.getByText(/Тестовые ответы помечаются/)).toBeTruthy();
  send("Demo question");

  expect(await screen.findByText("Mock answer")).toBeTruthy();
  expect(screen.getByRole("log").textContent).toContain("Демо-ответ");
});

test("puts a suggestion in the composer for editing and puts the cursor in the field", () => {
  fireEvent.click(screen.getByRole("button", { name: "Дай идеи" }));
  const input = screen.getByRole<HTMLInputElement>("textbox", { name: "Сообщение" });
  expect(input.value).toBe("Дай идеи для ");
  expect(document.activeElement).toBe(input);
  expect(fetchChat).not.toHaveBeenCalled();
});

test("keeps attachments on failure and includes their text through the existing Gateway endpoint", async () => {
  const file = new File(["Sample content"], "notes.txt", { type: "text/plain" });
  Object.defineProperty(file, "text", { value: async () => "Sample content" });
  const picker = document.querySelector<HTMLInputElement>("input[type=file]")!;
  fireEvent.change(picker, { target: { files: [file] } });
  expect(screen.getByRole("button", { name: "Убрать файл notes.txt" })).toBeTruthy();
  fetchChat.mockRejectedValueOnce(new TypeError("Failed to fetch")).mockResolvedValueOnce(reply("Recovered"));

  send("Сделай обзор");
  await screen.findByRole("alert");
  expect(screen.getByRole("button", { name: "Убрать файл notes.txt" })).toBeTruthy();

  fireEvent.click(screen.getByRole("button", { name: "Отправить" }));
  await screen.findByText("Recovered");
  const [url, options] = fetchChat.mock.calls[1];
  expect(url).toBe("/v1/chat/completions");
  expect(JSON.parse(String(options?.body))).toEqual({
    messages: [{ role: "user", content: "Сделай обзор\n\nФайл: notes.txt\nSample content" }],
  });
  expect(screen.queryByRole("button", { name: "Убрать файл notes.txt" })).toBeNull();
});
