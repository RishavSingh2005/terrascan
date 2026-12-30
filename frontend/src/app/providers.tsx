"use client";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState } from "react";

export function Providers({ children }: Readonly<{ children: React.ReactNode }>) {
  const [client] = useState(() => new QueryClient({
    defaultOptions: {
      queries: {
        retry: (failureCount, error) => {
          const status = typeof error === "object" && error !== null && "status" in error
            ? Number(error.status)
            : undefined;
          return failureCount < 1 && (!status || status >= 500 || status === 429);
        },
        refetchOnWindowFocus: false,
        staleTime: 15_000,
      },
    },
  }));
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}
