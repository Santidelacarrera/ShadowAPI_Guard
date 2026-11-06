import { describe, expect, it } from "vitest";
import { ago, methodColor, shortRef, statusTone } from "./ui";

describe("presentation helpers", () => {
  it("maps HTTP verbs to the semantic colours of the design", () => {
    expect(methodColor("GET")).toBe("emerald");
    expect(methodColor("POST")).toBe("blue");
    expect(methodColor("PUT")).toBe("amber");
    expect(methodColor("DELETE")).toBe("red");
    expect(methodColor("TRACE")).toBe("slate");
    expect(methodColor("GET", "violet")).toBe("violet"); // the server hint wins
  });
  it("tones status codes", () => {
    expect([200, 301, 403, 404, 500, null].map(statusTone)).toEqual(["emerald", "blue", "amber", "amber", "red", "slate"]);
  });
  it("shortens pseudonymous references", () => {
    expect(shortRef("0123456789abcdef0123456789abcdef")).toBe("01234567…cdef");
  });
  it("formats relative time", () => {
    const now = Date.parse("2026-01-01T00:10:00Z");
    expect(ago("2026-01-01T00:09:30Z", now)).toBe("hace 30s");
    expect(ago("2026-01-01T00:00:00Z", now)).toBe("hace 10 min");
    expect(ago(null)).toBe("—");
  });
});
