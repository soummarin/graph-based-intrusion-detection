import "@testing-library/jest-dom/vitest";
import { afterEach, beforeEach, vi } from "vitest";
import { session } from "../lib/api";

class RO { observe() {} unobserve() {} disconnect() {} }
vi.stubGlobal("ResizeObserver", RO);
window.scrollTo = vi.fn() as never;
beforeEach(() => session.set("test-token"));
afterEach(() => { vi.restoreAllMocks(); window.history.replaceState({}, "", "/"); });
