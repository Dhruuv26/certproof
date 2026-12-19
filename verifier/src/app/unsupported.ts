import { ERROR_COPY, ERROR_TITLE } from "./copy";
import { h } from "./dom";

export function showUnsupported(root: HTMLElement, missing: string[]): void {
  root.replaceChildren(h("div", { class: "app" },
    h("header", { class: "bar" }, h("span", { class: "brand" }, "KVIT Verify")),
    h("main", { class: "screen" }, h("section", { id: "error", "data-code": "UNSUPPORTED", role: "alert" },
      h("h1", { tabindex: "-1" }, ERROR_TITLE.UNSUPPORTED),
      h("p", { class: "lede" }, ERROR_COPY.UNSUPPORTED),
      h("p", { class: "mono small" }, "Missing: " + missing.join(", "))))));
}
