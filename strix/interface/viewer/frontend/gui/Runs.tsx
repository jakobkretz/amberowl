import { useEffect, useRef, useState } from "react";
import { FolderOpen, X } from "lucide-react";
import { listRuns, openRun, wantedRun, type RunSummary } from "./store";

/** A stored scan that says it is running was cut off, or another amberowl runs it. */
export const runStatus = (status: string) => (status === "running" ? "not finished" : status.replaceAll("_", " "));

const when = (iso: string) => {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
};

const matches = (run: RunSummary, search: string) =>
  [run.name, run.target, run.title].some((text) => text.toLowerCase().includes(search.trim().toLowerCase()));

/** The button that lists the scans of the current folder. */
export function Runs() {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  const [found, setFound] = useState<Awaited<ReturnType<typeof listRuns>> | null>(null);
  const [search, setSearch] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    dialog.current?.showModal();
    setError("");
    listRuns().then(setFound, (reason: Error) => setError(reason.message));
  }, [open]);

  const show = (run: RunSummary) => {
    dialog.current?.close();
    void openRun(run.current ? "" : run.name);
  };
  const shown = found?.runs.filter((run) => matches(run, search)) ?? [];
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}><FolderOpen aria-hidden="true" /> Scans</button>
      {open && (
        <dialog ref={dialog} className="panel runs" aria-label="Scans" onClose={() => setOpen(false)} onClick={(event) => event.target === dialog.current && dialog.current.close()}>
          <header>
            <h2>Scans</h2>
            <button type="button" className="chip" onClick={() => dialog.current?.close()}><X aria-hidden="true" /> Close</button>
          </header>
          {found && <p className="hint">In {found.folder}{found.total > found.runs.length && `, the newest ${found.runs.length} of ${found.total}`}</p>}
          {found && found.runs.length > 5 && (
            <input type="search" value={search} placeholder="Search by name or target" aria-label="Search scans" onChange={({ target }) => setSearch(target.value)} />
          )}
          {error && <p className="error" role="alert">{error}</p>}
          <ul>
            {!found && !error && <li className="empty">Reading the folder…</li>}
            {found && shown.length === 0 && <li className="empty">{found.runs.length ? "No scan matches." : "There are no scans in this folder yet."}</li>}
            {shown.map((run) => (
              <li key={run.name}>
                <button type="button" className="finding" aria-current={run.current ? !wantedRun : run.name === wantedRun} onClick={() => show(run)}>
                  <span className="finding-title">{run.name}</span>
                  {(run.title || run.target) && <span className="finding-meta">{run.title || run.target}</span>}
                  <span className="finding-meta">
                    {[when(run.started_at), run.current ? "current scan" : runStatus(run.status), run.findings === 1 ? "1 finding" : `${run.findings} findings`].filter(Boolean).join(" · ")}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </dialog>
      )}
    </>
  );
}
