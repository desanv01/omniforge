import { Suspense } from "react";

import { Cases } from "@/features/cases/cases";

export default function CasesPage() {
  return (
    <Suspense fallback={<p role="status">Opening cases…</p>}>
      <Cases />
    </Suspense>
  );
}
