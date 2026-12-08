import type { ReactNode } from "react";
import { GLOSSARY } from "../util/glossary";

/** A term with its plain-words explanation on hover (dotted underline). */
export function Term({ k, children }: { k: keyof typeof GLOSSARY; children: ReactNode }) {
  return (
    <span className="term" title={GLOSSARY[k]}>
      {children}
    </span>
  );
}
