"use client";
import { useState } from "react";

export function Copy({ text }: { text: string }) {
  const [state, setState] = useState("Copy");
  const copy = () => navigator.clipboard.writeText(text).then(() => setState("Copied"), () => setState("Copy failed")).then(() => setTimeout(() => setState("Copy"), 1500));
  return <button type="button" className="copy" onClick={copy} aria-live="polite">{state}</button>;
}
