module.exports = {
  apps: [
    {
      name: "autosecure-api",
      cwd: __dirname,
      script: ".venv/bin/python",
      args: "-m uvicorn app:app --host 127.0.0.1 --port 8000 --app-dir web",
      env: {
        // Public UI origin(s) for CORS
        CORS_ORIGINS:
          "https://jsec.ppagtool.sbs,http://127.0.0.1:3010,http://localhost:3010",
        COOKIE_SECURE: "true",
      },
      autorestart: true,
      max_restarts: 10,
    },
    {
      name: "autosecure-web",
      cwd: __dirname,
      script: "node",
      args: "web/.output/server/index.mjs",
      env: {
        NITRO_HOST: "127.0.0.1",
        HOST: "127.0.0.1",
        PORT: "3010",
        NITRO_PORT: "3010",
      },
      autorestart: true,
      max_restarts: 10,
    },
    {
      name: "autosecure-bot",
      cwd: __dirname,
      script: ".venv/bin/python",
      args: "bot.py",
      autorestart: true,
      max_restarts: 10,
    },
  ],
};
