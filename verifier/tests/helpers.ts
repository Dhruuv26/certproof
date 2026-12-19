import { readFileSync } from "node:fs";
import { hexToBytes } from "@noble/hashes/utils.js";
export const vec = (n: string) => JSON.parse(readFileSync(new URL(`../../spec/vectors/${n}`, import.meta.url), "utf-8"));
export const hex = (s: string) => hexToBytes(s);
