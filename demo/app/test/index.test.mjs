import { test } from "node:test";
import assert from "node:assert/strict";
import { greet } from "../src/index.js";

test("greets by name", () => {
  assert.equal(greet(["--name", "Ada"]), "Hello, Ada!");
});

test("defaults to world", () => {
  assert.equal(greet([]), "Hello, world!");
});

test("ignores unknown flags", () => {
  assert.equal(greet(["--name", "Bob", "--verbose"]), "Hello, Bob!");
});
