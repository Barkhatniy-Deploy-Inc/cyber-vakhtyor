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
  fireEvent.change(screen.getByRole("textbox", { name: "Message" }), { target: { value: content } });
  fireEvent.click(screen.getByRole("button", { name: "Send" }));
}

function reply(content: string, mock = false) {
  return Response.json({
    choices: [{ message: { role: "assistant", content } }],
    system_fingerprint: mock ? "mock" : "provider",
  });
}

test("sends turns to the Gateway with only the chat payload and renders the replies", async () => {
  fetchChat.mockResolvedValueOnce(reply("First answer")).mockResolvedValueOnce(reply("Second answer"));

  send("  First question  ");

  expect(await screen.findByText("First answer")).toBeTruthy();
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
  const button = screen.getByRole<HTMLButtonElement>("button", { name: "Send" });
  expect(button.disabled).toBe(true);
  fireEvent.submit(button.form!);
  expect(fetchChat).not.toHaveBeenCalled();
});

test("shows a loading status and disables sending until the reply arrives", async () => {
  let resolveRequest!: (response: Response) => void;
  fetchChat.mockReturnValue(new Promise((resolve) => { resolveRequest = resolve; }));

  send("Are you there?");

  expect(screen.getByRole("status").textContent).toContain("Waiting for the Gateway");
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Send" }).disabled).toBe(true);
  expect(screen.getByText("Are you there?")).toBeTruthy();

  resolveRequest(reply("Yes"));

  expect(await screen.findByText("Yes")).toBeTruthy();
  expect(screen.queryByRole("status")).toBeNull();
});

test("shows network errors and restores the message for retry", async () => {
  fetchChat.mockRejectedValueOnce(new TypeError("Failed to fetch")).mockResolvedValueOnce(reply("Recovered"));
  send("Try this message");

  expect((await screen.findByRole("alert")).textContent).toContain("Could not reach the Gateway");
  expect(screen.getByRole<HTMLInputElement>("textbox").value).toBe("Try this message");
  fireEvent.click(screen.getByRole("button", { name: "Send" }));

  expect(await screen.findByText("Recovered")).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(fetchChat.mock.calls[1][1]?.body).toEqual(fetchChat.mock.calls[0][1]?.body);
});

test("shows the Gateway's upstream error without rendering an assistant reply", async () => {
  fetchChat.mockResolvedValueOnce(Response.json(
    { error: { message: "Upstream LLM request timed out" } },
    { status: 504 },
  ));

  send("A question");

  expect((await screen.findByRole("alert")).textContent).toBe("Upstream LLM request timed out");
  expect(screen.queryByText(/^Assistant/)).toBeNull();
  expect(screen.queryByRole("status")).toBeNull();
});

test("shows an error for a response without chat content", async () => {
  fetchChat.mockResolvedValueOnce(Response.json({ choices: [] }));

  send("A question");

  expect((await screen.findByRole("alert")).textContent).toBe("The Gateway returned no chat reply.");
});

test("labels a mock reply as part of the demo", async () => {
  fetchChat.mockResolvedValueOnce(reply("Mock answer", true));

  send("Demo question");

  expect(await screen.findByText("Mock answer")).toBeTruthy();
  expect(screen.getByText("Assistant (mock):")).toBeTruthy();
  expect(screen.getByText(/Mock replies are for demonstration only/)).toBeTruthy();
});
