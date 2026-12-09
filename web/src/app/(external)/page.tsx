"use client";

// Next's static export (`output: "export"`) cannot honour a server-side
// redirect() — it bakes a NEXT_REDIRECT error digest into the prerendered HTML.
// Do the jump on the client, with a meta refresh and a visible link as fallbacks
// so the first paint is a real page, not __next_error__.
import { useEffect } from "react";

import { useRouter } from "next/navigation";

import { useUITranslation } from "@/i18n/use-ui-translation";

const TARGET = "/function/tasks";

export default function Home() {
  const router = useRouter();
  const { ui } = useUITranslation();

  useEffect(() => {
    router.replace(TARGET);
  }, [router]);

  return (
    <main className="flex min-h-screen items-center justify-center p-6">
      <meta http-equiv="refresh" content={`0;url=${TARGET}`} />
      <a href={TARGET} className="text-primary underline underline-offset-2">
        {ui("screen.root.redirecting")}
      </a>
    </main>
  );
}
