import { useCallback, useEffect, useRef, useState } from "react";
import { ComputingError, errorMessage } from "../api/client";

const RETRY_MS = 2000;

export interface AnalysisState<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  /** 0-100 while the server answers 202 "computing"; null otherwise. */
  progress: number | null;
  reload: () => void;
}

/**
 * Loads `fetcher()` and, while the server answers 202 computing, retries every 2 s
 * and exposes the progress. Re-runs whenever `key` changes. The previous key's data
 * stays while the new request is on its way (paging does not flicker) and goes
 * when that fails or is still being computed: it would pass for the answer.
 */
export function useAnalysis<T>(fetcher: () => Promise<T>, key: string, enabled = true): AnalysisState<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [progress, setProgress] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const [nonce, setNonce] = useState(0);
  const fetchRef = useRef(fetcher);
  fetchRef.current = fetcher;
  /** The key `data` was loaded for. */
  const dataKey = useRef<string | null>(null);

  useEffect(() => {
    if (!enabled) return;
    let live = true;
    let timer = 0;
    const attempt = () => {
      setLoading(true);
      fetchRef
        .current()
        .then((d) => {
          if (!live) return;
          dataKey.current = key;
          setData(d);
          setError(null);
          setProgress(null);
          setLoading(false);
        })
        .catch((e: unknown) => {
          if (!live) return;
          if (dataKey.current !== key) setData(null);
          if (e instanceof ComputingError) {
            setError(null);
            setProgress(e.progress);
            timer = window.setTimeout(attempt, RETRY_MS);
            return;
          }
          setError(errorMessage(e));
          setProgress(null);
          setLoading(false);
        });
    };
    attempt();
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [key, nonce, enabled]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);
  return { data, loading, error, progress, reload };
}
