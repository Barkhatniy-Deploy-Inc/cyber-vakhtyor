import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "GATEWAY_DEV_URL");
  const gateway = env.GATEWAY_DEV_URL || "http://127.0.0.1:8000";
  return {
    plugins: [react()],
    server: {
      proxy: {
        "^/v1/chat/completions$": gateway,
        "^/v1/profile$": gateway,
        "^/v1/admin/policies(?:/[a-z0-9][a-z0-9_-]{0,63})?$": gateway,
        "^/v1/admin/audit(?:\\?.*)?$": gateway,
        "^/v1/admin/audit/[0-9]{1,20}-[0-9]{1,20}$": gateway,
      },
    },
  };
});
