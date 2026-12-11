import { describe, expect, it } from "vitest";
import { COMMANDS, CONFIRMABLE, parseTyped } from "./commands.js";

describe("parseTyped", () => {
  it("parses /freeq:<sub> strictly by default", () => {
    expect(parseTyped("/freeq:join #dev")).toEqual({ name: "join", line: "join #dev", yes: false });
    expect(parseTyped("/freeq:status")).toEqual({ name: "status", line: "status", yes: false });
    expect(parseTyped("/freeq status")).toBeUndefined();
    expect(parseTyped("/freeq join #dev")).toBeUndefined();
  });

  it("parses both /freeq <sub> and /freeq:<sub> when allowSpace is true", () => {
    expect(parseTyped("/freeq status", { allowSpace: true })).toEqual({ name: "status", line: "status", yes: false });
    expect(parseTyped("/freeq:status", { allowSpace: true })).toEqual({ name: "status", line: "status", yes: false });
    expect(parseTyped("  /freeq  join  #dev ", { allowSpace: true })).toEqual({
      name: "join",
      line: "join #dev",
      yes: false,
    });
    expect(parseTyped("/freeq trust did:plc:x request yes", { allowSpace: true })).toEqual({
      name: "trust",
      line: "trust did:plc:x request",
      yes: true,
    });
    expect(parseTyped("/freeq nope", { allowSpace: true })).toBeUndefined();
    expect(parseTyped("please /freeq status", { allowSpace: true })).toBeUndefined();
  });

  it("exposes COMMANDS and CONFIRMABLE", () => {
    expect(COMMANDS.length).toBeGreaterThan(10);
    expect(CONFIRMABLE.has("trust")).toBe(true);
    expect(CONFIRMABLE.has("takeover")).toBe(true);
    expect(CONFIRMABLE.has("status")).toBe(false);
  });
});
