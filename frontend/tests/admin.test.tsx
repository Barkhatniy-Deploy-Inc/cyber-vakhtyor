import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { AdminPanel } from "../src/AdminPanel";
import { AuditExplorer } from "../src/AuditExplorer";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("saves only the edited group policy fields and shows the returned version", async () => {
  const guest = { profile_id: "guest", version: 1, semantic_cache: { enabled: true, ttl_seconds: 60 } };
  const fetchAdmin = vi.fn<typeof fetch>().mockImplementation(async (url) => {
    if (url === "/v1/admin/policies") return Response.json({ count: 1, groups: { guest } });
    if (url === "/v1/admin/audit?limit=500") return Response.json({ events: [], redis_available: true });
    return Response.json({ profile: { ...guest, version: 2, semantic_cache: { ...guest.semantic_cache, enabled: false } } });
  });
  vi.stubGlobal("fetch", fetchAdmin);
  render(<AdminPanel token="admin-test-token" onAuthError={vi.fn()} onSignOut={vi.fn()} />);

  fireEvent.click(screen.getByRole("button", { name: "Политики" }));
  fireEvent.click(await screen.findByRole("checkbox", { name: "Семантический кеш" }));
  fireEvent.click(screen.getByRole("button", { name: "Сохранить политику" }));

  expect((await screen.findByText("Сохранена версия 2.")).textContent).toBeTruthy();
  const save = fetchAdmin.mock.calls.find(([url]) => url === "/v1/admin/policies/guest");
  expect(save?.[1]?.method).toBe("PUT");
  expect(save?.[1]?.headers).toMatchObject({ "X-Admin-Token": "admin-test-token" });
  expect(JSON.parse(String(save?.[1]?.body))).toEqual({ semantic_cache: { enabled: false } });
});

test("combines audit filters, paginates the bounded sample and resets filters", () => {
  const events = Array.from({ length: 26 }, (_, index) => ({
    id: `2-${index}`, request_id: `request-${index}`, timestamp: "2025-01-01T12:00:00Z",
    user_group: index === 0 ? "support" : "sales", action: index % 2 ? "allow" : "blocked",
    response_status: index % 2 ? "200" : "403", reason: index === 0 ? "matched_rule" : "",
  }));
  render(<AuditExplorer audit={{ events, redis_available: true }} token="test-token" onAuthError={vi.fn()} />);

  expect(screen.getByText("Страница 1 из 2")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Далее" }));
  expect(screen.getByText("Страница 2 из 2")).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Группа"), { target: { value: "support" } });
  fireEvent.change(screen.getByLabelText("Результат"), { target: { value: "blocked" } });
  fireEvent.change(screen.getByLabelText("Поиск по журналу"), { target: { value: "matched_rule" } });
  expect(screen.getByText("Найдено 1 из 26 загруженных событий.")).toBeTruthy();
  expect(screen.getByText("request-0")).toBeTruthy();
  fireEvent.change(screen.getByLabelText("HTTP-статус"), { target: { value: "200" } });
  expect(screen.getByText("По этим фильтрам событий нет.")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Сбросить фильтры" }));
  expect(screen.getByText("Страница 1 из 2")).toBeTruthy();
});

test("sorts group names in the audit filter in natural order", () => {
  const events = ["ops-10", "ops-2", "ops-1", "ops-2"].map((user_group, index) => ({ id: `3-${index}`, user_group }));
  render(<AuditExplorer audit={{ events, redis_available: true }} token="test-token" onAuthError={vi.fn()} />);

  const groups = within(screen.getByRole("combobox", { name: "Группа" }));
  expect(groups.getAllByRole("option").map((option) => option.textContent)).toEqual([
    "Все группы", "ops-1", "ops-2", "ops-10",
  ]);
});
