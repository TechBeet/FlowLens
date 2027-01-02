import { describe, expect, it } from "vitest";
import { isEditableTarget, nextNavIndex, resolveShortcut, type KeyboardEventLike } from "./shortcuts";

function ev(over: Partial<KeyboardEventLike>): KeyboardEventLike {
  return { key: "", ...over };
}

describe("HDP keyboard shortcut resolver", () => {
  it("maps F4/F5/F6 and Shift+2 to the pane toggles (no old mappings)", () => {
    expect(resolveShortcut(ev({ key: "F4", code: "F4" }))).toBe("toggle-summary");
    expect(resolveShortcut(ev({ key: "F5", code: "F5" }))).toBe("toggle-timeline");
    expect(resolveShortcut(ev({ key: "F6", code: "F6" }))).toBe("toggle-structure");
    expect(resolveShortcut(ev({ key: "@", code: "Digit2", shiftKey: true }))).toBe(
      "toggle-transform",
    );
    // Old F4/F6 mappings (filter/highlight) no longer exist.
    expect(resolveShortcut(ev({ key: "F4", code: "F4", shiftKey: true }))).toBeNull();
  });

  it("maps Shift+5/4/7/3 to the four statistics views", () => {
    expect(resolveShortcut(ev({ key: "%", code: "Digit5", shiftKey: true }))).toBe("stats-domain");
    expect(resolveShortcut(ev({ key: "$", code: "Digit4", shiftKey: true }))).toBe("stats-content");
    expect(resolveShortcut(ev({ key: "&", code: "Digit7", shiftKey: true }))).toBe(
      "stats-duration",
    );
    expect(resolveShortcut(ev({ key: "#", code: "Digit3", shiftKey: true }))).toBe("stats-size");
    // Shift+5 without physical code still resolves via the shifted symbol.
    expect(resolveShortcut(ev({ key: "%", shiftKey: true }))).toBe("stats-domain");
    // Shift+1 is not bound.
    expect(resolveShortcut(ev({ key: "!", code: "Digit1", shiftKey: true }))).toBeNull();
  });

  it("separates F2 (next bookmark) from Ctrl+F2 (toggle bookmark)", () => {
    expect(resolveShortcut(ev({ key: "F2", code: "F2" }))).toBe("bookmark-next");
    expect(resolveShortcut(ev({ key: "F2", code: "F2", ctrlKey: true }))).toBe("bookmark-toggle");
    expect(resolveShortcut(ev({ key: "F2", code: "F2", ctrlKey: true, shiftKey: true }))).toBeNull();
  });

  it("separates Ctrl+Y (reset Ui) from Ctrl+Z (undo delete)", () => {
    expect(resolveShortcut(ev({ key: "y", code: "KeyY", ctrlKey: true }))).toBe("reset-ui");
    expect(resolveShortcut(ev({ key: "z", code: "KeyZ", ctrlKey: true }))).toBe("undo-delete");
    expect(resolveShortcut(ev({ key: "Z", code: "KeyZ", ctrlKey: true, shiftKey: true }))).toBeNull();
    expect(resolveShortcut(ev({ key: "y", code: "KeyY" }))).toBeNull();
  });

  it("keeps Ctrl+L, Ctrl+E, Del and Ctrl+1/Ctrl+2", () => {
    expect(resolveShortcut(ev({ key: "l", code: "KeyL", ctrlKey: true }))).toBe("clear");
    expect(resolveShortcut(ev({ key: "e", code: "KeyE", ctrlKey: true }))).toBe("export-excel");
    expect(resolveShortcut(ev({ key: "Delete" }))).toBe("delete-selected");
    expect(resolveShortcut(ev({ key: "1", code: "Digit1", ctrlKey: true }))).toBe("focus-request");
    expect(resolveShortcut(ev({ key: "2", code: "Digit2", ctrlKey: true }))).toBe("focus-response");
    expect(resolveShortcut(ev({ key: "1", code: "Digit1" }))).toBeNull();
  });

  it("treats Meta as Ctrl, rejects Alt combos and resolves Numpad digits", () => {
    expect(resolveShortcut(ev({ key: "y", code: "KeyY", metaKey: true }))).toBe("reset-ui");
    expect(resolveShortcut(ev({ key: "F2", code: "F2", metaKey: true }))).toBe("bookmark-toggle");
    expect(resolveShortcut(ev({ key: "1", code: "Numpad1", ctrlKey: true }))).toBe("focus-request");
    expect(resolveShortcut(ev({ key: "5", code: "Numpad5", shiftKey: true }))).toBe("stats-domain");
    expect(resolveShortcut(ev({ key: "F4", code: "F4", altKey: true }))).toBeNull();
    expect(resolveShortcut(ev({ key: "y", code: "KeyY", ctrlKey: true, altKey: true }))).toBeNull();
    expect(resolveShortcut(ev({ key: "Y", code: "KeyY", ctrlKey: true, shiftKey: true }))).toBeNull();
    expect(resolveShortcut(ev({ key: "F2", code: "F2", altKey: true }))).toBeNull();
  });

  it("computes ArrowUp/ArrowDown table navigation with clamped edges", () => {
    expect(nextNavIndex(-1, 0, 1)).toBe(-1);
    expect(nextNavIndex(-1, 3, 1)).toBe(0); // no selection + down = first row
    expect(nextNavIndex(-1, 3, -1)).toBe(2); // no selection + up = last row
    expect(nextNavIndex(0, 3, 1)).toBe(1);
    expect(nextNavIndex(1, 3, -1)).toBe(0);
    expect(nextNavIndex(0, 3, -1)).toBe(0); // clamps at top (no wrap)
    expect(nextNavIndex(2, 3, 1)).toBe(2); // clamps at bottom (no wrap)
    expect(nextNavIndex(9, 3, 1)).toBe(0); // stale index restarts at the first row
  });

  it("ignores shortcuts while an input, textarea, select or contentEditable is focused", () => {
    expect(isEditableTarget({ tagName: "INPUT" })).toBe(true);
    expect(isEditableTarget({ tagName: "textarea" })).toBe(true);
    expect(isEditableTarget({ tagName: "SELECT" })).toBe(true);
    expect(isEditableTarget({ tagName: "DIV", isContentEditable: true })).toBe(true);
    expect(isEditableTarget({ tagName: "DIV", getAttribute: () => "" })).toBe(true);
    expect(isEditableTarget({ tagName: "DIV", getAttribute: () => null })).toBe(false);

    const input = { tagName: "INPUT" };
    expect(resolveShortcut(ev({ key: "F4", code: "F4", target: input }))).toBeNull();
    expect(resolveShortcut(ev({ key: "Delete", target: input }))).toBeNull();
    expect(
      resolveShortcut(ev({ key: "z", code: "KeyZ", ctrlKey: true, target: { tagName: "TEXTAREA" } })),
    ).toBeNull();
    expect(resolveShortcut(ev({ key: "F4", code: "F4", target: { tagName: "BODY" } }))).toBe(
      "toggle-summary",
    );
  });
});
