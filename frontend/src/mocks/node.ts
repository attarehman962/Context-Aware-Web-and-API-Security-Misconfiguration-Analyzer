import { setupServer } from "msw/node";

import { createHandlers, type HandlerOptions } from "./handlers";

export function createMockServer(options?: HandlerOptions) {
  return setupServer(...createHandlers(options));
}
