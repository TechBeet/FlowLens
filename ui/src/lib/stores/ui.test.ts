/**
 * Shell UI store tests (align-hdp-parity Task 11.1): the docked panes,
 * messages overlay, capture drawer and rail menus share one single slot —
 * opening any one closes all others.
 */
import { beforeEach, describe, expect, it } from "vitest";
import { ui } from "./ui.svelte";

function reset(): void {
  ui.activePane = null;
  ui.messagesPaneOpen = false;
  ui.panelOpen = false;
  ui.settingsMenu = null;
  ui.profileMenuOpen = false;
  ui.lastStats = "stats-domain";
}

function slots() {
  return {
    activePane: ui.activePane,
    messagesPaneOpen: ui.messagesPaneOpen,
    panelOpen: ui.panelOpen,
    settingsMenu: ui.settingsMenu,
  };
}

beforeEach(reset);

describe("ui store single-slot panels", () => {
  it("openPane closes the messages overlay, capture drawer and rail menu", () => {
    ui.messagesPaneOpen = true;
    ui.panelOpen = true;
    ui.settingsMenu = "settings";
    ui.openPane("summary");
    expect(slots()).toEqual({
      activePane: "summary",
      messagesPaneOpen: false,
      panelOpen: false,
      settingsMenu: null,
    });
    ui.openPane("timeline");
    expect(slots().activePane).toBe("timeline");
    expect(slots().activePane).not.toBe("summary");
  });

  it("togglePane opens the pane and a second call on the same pane closes it", () => {
    ui.togglePane("summary");
    expect(slots().activePane).toBe("summary");
    ui.togglePane("summary");
    expect(slots().activePane).toBeNull();
    ui.togglePane("summary");
    ui.togglePane("transform");
    expect(slots().activePane).toBe("transform");
  });

  it("toggleMessagesPane occupies the slot and toggles closed", () => {
    ui.activePane = "summary";
    ui.panelOpen = true;
    ui.settingsMenu = "system";
    ui.toggleMessagesPane();
    expect(slots()).toEqual({
      activePane: null,
      messagesPaneOpen: true,
      panelOpen: false,
      settingsMenu: null,
    });
    ui.toggleMessagesPane();
    expect(slots()).toEqual({
      activePane: null,
      messagesPaneOpen: false,
      panelOpen: false,
      settingsMenu: null,
    });
  });

  it("toggleCapturePanel occupies the slot and toggles closed", () => {
    ui.activePane = "structure";
    ui.messagesPaneOpen = true;
    ui.settingsMenu = "tray";
    ui.toggleCapturePanel();
    expect(slots()).toEqual({
      activePane: null,
      messagesPaneOpen: false,
      panelOpen: true,
      settingsMenu: null,
    });
    ui.toggleCapturePanel();
    expect(slots().panelOpen).toBe(false);
  });

  it("toggleMenu occupies the slot, switches between menus and toggles closed", () => {
    ui.activePane = "summary";
    ui.messagesPaneOpen = true;
    ui.panelOpen = true;
    ui.toggleMenu("settings");
    expect(slots()).toEqual({
      activePane: null,
      messagesPaneOpen: false,
      panelOpen: false,
      settingsMenu: "settings",
    });
    ui.toggleMenu("system");
    expect(slots().settingsMenu).toBe("system");
    ui.toggleMenu("system");
    expect(slots().settingsMenu).toBeNull();
  });

  it("remembers the last statistics pane when opening stats-*", () => {
    ui.openPane("stats-content");
    expect(slots().activePane).toBe("stats-content");
    expect(ui.lastStats).toBe("stats-content");
  });
});
