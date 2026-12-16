import { mount } from "svelte";
import { invoke } from "@tauri-apps/api/core";
import "./app.css";
import App from "./App.svelte";

// Surface page errors on the shell's stdout: headless probe runs have no
// devtools, and "window opened but nothing happened" is undebuggable.
window.addEventListener("error", (event) => {
  void invoke("frontend_log", {
    message: `error: ${event.message} at ${event.filename}:${event.lineno}`,
  }).catch(() => {});
});
window.addEventListener("unhandledrejection", (event) => {
  void invoke("frontend_log", {
    message: `unhandled rejection: ${String(event.reason)}`,
  }).catch(() => {});
});

const app = mount(App, { target: document.getElementById("app")! });

export default app;
