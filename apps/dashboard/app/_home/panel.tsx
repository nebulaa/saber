"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, type ReactNode } from "react";

/** Detail over the page. It lives in the URL, so back, reload and sharing a link all work. */
export function Panel({ id, title, close, tags, children }: { id: string; title: string; close: string; tags: ReactNode; children: ReactNode }) {
  const router = useRouter();
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
    dialog?.scrollTo(0, 0);
  }, [id]);
  const leave = () => router.push(close, { scroll: false });
  return (
    <dialog ref={ref} className="panel" aria-label={title} onCancel={(e) => { e.preventDefault(); leave(); }} onClick={(e) => { if (e.target === e.currentTarget) leave(); }}>
      <div className="panel-body">
        <div className="panel-top">{tags}<Link className="pill" href={close} scroll={false} prefetch={false}>Close</Link></div>
        {children}
      </div>
    </dialog>
  );
}
