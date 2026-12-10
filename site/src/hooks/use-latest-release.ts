import { useEffect, useState } from "react";

const API = "https://api.github.com/repos/Edgarcsr/agentq/releases/latest";

export interface Asset {
  name: string;
  url: string;
}

export type Release =
  | { state: "loading" }
  | { state: "none" }
  | { state: "ready"; tag: string; page: string; assets: Asset[] };

interface ApiRelease {
  tag_name: string;
  html_url: string;
  assets: { name: string; browser_download_url: string }[];
}

/** The latest published release, or `none` while the repository has none. */
export const useLatestRelease = (): Release => {
  const [release, setRelease] = useState<Release>({ state: "loading" });

  useEffect(() => {
    const controller = new AbortController();
    const load = async () => {
      try {
        const response = await fetch(API, { signal: controller.signal });
        if (!response.ok) {
          setRelease({ state: "none" });
          return;
        }
        const data = (await response.json()) as ApiRelease;
        setRelease({
          assets: data.assets.map((asset) => ({
            name: asset.name,
            url: asset.browser_download_url,
          })),
          page: data.html_url,
          state: "ready",
          tag: data.tag_name,
        });
      } catch {
        // Offline, rate limited or unmounted: fall back to building from source.
        if (!controller.signal.aborted) {
          setRelease({ state: "none" });
        }
      }
    };
    load();
    return () => controller.abort();
  }, []);

  return release;
};
