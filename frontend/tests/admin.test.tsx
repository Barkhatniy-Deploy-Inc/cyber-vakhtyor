import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { AdminPanel } from "../src/AdminPanel";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("saves only the edited group policy fields and shows the returned version", async () => {
  const guest = { profile_id: "guest", version: 1, semantic_cache: { enabled: true, ttl_seconds: 60 } };
  const fetchAdmin = vi.fn<typeof fetch>().mockImplementation(async (url) => {
    if (url === "/v1/admin/policies") return Response.json({ count: 1, groups: { guest } });
    if (url === "/v1/admin/audit?limit=100") return Response.json({ events: [], redis_available: true });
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
