# Tooken React Chat Implementation Plan

**Goal:** Add a small React chat demo that uses the Gateway as its only browser-facing API and can route requests to Tooken Club through backend configuration.

**Architecture:** React renders a chat screen and calls `POST /v1/chat/completions` on the Gateway. The Gateway owns Tooken credentials and upstream calls; `TOOKEN_MODE=mock` remains the safe default for local development. No token is embedded in frontend code.

**Tech Stack:** React, TypeScript, Vite, FastAPI Gateway, Tooken Club OpenAI-compatible upstream where supported, Docker Compose.

**Spec:** User request and GitHub issue created for the frontend work.

## Global Constraints

- The browser must never receive or store `TOOKEN_API_TOKEN`.
- Mock mode remains the default and is explicitly labelled as a demo, not security protection.
- The frontend talks to Gateway only; it does not call Tooken or Redis directly.
- Keep the scope to a hackathon chat demo; no user accounts, streaming, persistence, or production deployment.

## Tasks

- [ ] Confirm Tooken Club API URL, authentication header, model identifier, and request/response compatibility with the backend owner.
- [ ] Implement the Gateway Tooken adapter behind `TOOKEN_MODE`, with timeout and safe upstream error handling; preserve mock mode.
- [ ] Scaffold the React/Vite client with chat history, loading/error states, clear mock label, and configurable Gateway base URL.
- [ ] Add frontend unit/component tests for send, empty input, loading, error, and mock response rendering.
- [ ] Add Compose/dev integration and README instructions; verify token remains backend-only.
- [ ] Run frontend build/tests plus existing gateway, Compose, and smoke checks.

## Acceptance criteria

- A user can type a message and see the Gateway response in the browser.
- Mock mode works without a Tooken token and is visibly labelled.
- Tooken mode reads credentials only from backend environment variables and returns a controlled error on missing token, timeout, or upstream failure.
- Browser requests contain no Tooken token and use only the Gateway endpoint.
- README documents local startup and the required empty `.env.example` variables.

## Deferred

Streaming, authentication/accounts, chat persistence, Redis-backed history, moderation UI, mobile polish, and production deployment are outside this hackathon task.
