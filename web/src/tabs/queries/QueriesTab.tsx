import { useEffect, useMemo, useRef, useState } from "react";
import { api, errorMessage } from "../../api/client";
import { useConfirm } from "../../components/ConfirmDialog";
import type { HistoryGraph, PrebuiltQuery, SavedQuery } from "../../api/types";
import { useSettings } from "../../settings/SettingsContext";
import { useApp } from "../../state/AppContext";
import { useCatalog } from "../../state/CatalogContext";
import { QueryEditor } from "./QueryEditor";
import { QueryLibrary, type RunRequest } from "./QueryLibrary";
import { SavedQueries } from "./SavedQueries";
import { SaveQueryDialog } from "./SaveQueryDialog";
import { clearQueryRun, useQueryRunRequest } from "./runRequest";
import { graphLabel, useQueryRunner, type PastGraph } from "./useQueryRunner";

const DEFAULT_QUERY = "MATCH (n {tier0:true}) RETURN n";

export function QueriesTab() {
  const { notify, editorRequest, setTab, select } = useApp();
  const [confirm, confirmDialog] = useConfirm();
  const { settings } = useSettings();
  const runner = useQueryRunner();
  const [text, setText] = useState(() => runner.recent[0]?.query ?? DEFAULT_QUERY);
  const [limit, setLimit] = useState(settings.queryLimit);
  const [filter, setFilter] = useState("");
  const [prebuilt, setPrebuilt] = useState<PrebuiltQuery[]>([]);
  const [prebuiltError, setPrebuiltError] = useState<string | null>(null);
  const [saved, setSaved] = useState<SavedQuery[]>([]);
  const [savedError, setSavedError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<{ editing: SavedQuery | null } | null>(null);
  const [history, setHistory] = useState<HistoryGraph[]>([]);
  const [pastId, setPastId] = useState("");
  const { generation } = useCatalog();

  // Kept past graphs; refreshed when a new graph is loaded.
  useEffect(() => {
    api.historyGraphs().then(
      (h) => setHistory(h.graphs.filter((g) => !g.active)),
      () => setHistory([]),
    );
  }, [generation]);
  const pastGraph = history.find((g) => g.snapshot_id === pastId);
  const past: PastGraph | null = pastGraph ? { id: pastGraph.snapshot_id, label: graphLabel(pastGraph) } : null;

  // "Open in editor" from Findings / Zones.
  useEffect(() => {
    if (editorRequest) setText(editorRequest.text);
  }, [editorRequest]);

  // A query run from elsewhere (the "marked owned" toast): show it here and run it on the current graph.
  const runRequest = useQueryRunRequest();
  const handledRun = useRef(0);
  useEffect(() => {
    if (!runRequest || runRequest.nonce === handledRun.current) return;
    handledRun.current = runRequest.nonce;
    clearQueryRun(runRequest);
    setTab("queries");
    // On a phone the details drawer covers the canvas: close it so the drawing shows.
    if (window.matchMedia("(max-width: 700px)").matches) select(null);
    setText(runRequest.query);
    void runner.run(runRequest.query, { title: runRequest.title, limit, past: null });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- runs once per request
  }, [runRequest]);

  // A changed default limit in Settings applies to the editor too.
  useEffect(() => setLimit(settings.queryLimit), [settings.queryLimit]);

  useEffect(() => {
    api.queries().then(setPrebuilt, (e: unknown) => setPrebuiltError(errorMessage(e)));
    api.savedQueries().then(setSaved, (e: unknown) => setSavedError(errorMessage(e)));
  }, []);

  const categories = useMemo(() => [...new Set(saved.map((q) => q.category))].sort(), [saved]);

  const run = ({ query, title }: RunRequest) => {
    setText(query);
    void runner.run(query, { title, limit, past });
  };

  const remove = async (q: SavedQuery) => {
    if (!(await confirm({ title: `Delete saved query “${q.name}”?`, body: "This cannot be undone.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await api.deleteSavedQuery(q.id);
      setSaved((s) => s.filter((x) => x.id !== q.id));
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  return (
    <div className="tab-body">
      {confirmDialog}
      <QueryEditor
        text={text}
        setText={setText}
        limit={limit}
        setLimit={setLimit}
        runner={runner}
        onRun={() => run({ query: text })}
        onSave={() => setDialog({ editing: null })}
        history={history}
        pastId={past ? pastId : ""}
        setPastId={setPastId}
        onCompare={past ? () => void runner.compare(text, past) : undefined}
      />

      <QueryLibrary
        prebuilt={prebuilt}
        error={prebuiltError}
        recent={runner.recent}
        onClearRecent={runner.clearRecent}
        running={runner.running}
        onRun={run}
        filter={filter}
        onFilter={setFilter}
        savedSection={
          <SavedQueries
            saved={saved}
            error={savedError}
            filter={filter}
            running={runner.running}
            onRun={run}
            onEdit={(q) => setDialog({ editing: q })}
            onDelete={(q) => void remove(q)}
          />
        }
      />

      {dialog && (
        <SaveQueryDialog
          editing={dialog.editing}
          initialQuery={text}
          categories={categories}
          onClose={() => setDialog(null)}
          onSaved={(q) => {
            setSaved((s) => [...s.filter((x) => x.id !== q.id), q]);
            setDialog(null);
            notify(`Saved “${q.name}” in ${q.category}.`);
          }}
        />
      )}
    </div>
  );
}
