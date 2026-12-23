import { Type } from '@google/genai';
import { generateStructuredWithProvider, getProvidersSnapshot } from './llmProvidersRouter.ts';
import { getJediStore, type JediStore } from './storage.ts';
import {
  assertResolvedHostIsSafe,
  readResponseTextCapped,
  validateSafeHttpUrl,
} from './urlSafety.ts';

export interface FirecrawlConfig {
  apiUrl: string;
  apiKey?: string;
  enabled: boolean;
}

export interface DeepWebDocument {
  url: string;
  title: string;
  markdown: string;
  engine: 'firecrawl-local' | 'github-advisories' | 'nvd-api' | 'direct-fetch';
}

export interface DeepWebKeyFact {
  fact: string;
  url: string;
}

export interface DeepWebSearchResult {
  query: string;
  engineUsed: 'firecrawl-local' | 'direct-fetch-fallback';
  firecrawlReachable: boolean;
  firecrawlUrl: string;
  documents: DeepWebDocument[];
  mappedUrls?: string[];
  distilledBrief?: string;
  keyFacts?: DeepWebKeyFact[];
  durationMs: number;
  warnings: string[];
}

export function getFirecrawlConfig(store?: JediStore): FirecrawlConfig {
  const s = store ?? getJediStore();
  const saved = s.getSetting<Partial<FirecrawlConfig>>('firecrawl_config');
  const envUrl = process.env.FIRECRAWL_API_URL?.trim();
  const envKey = process.env.FIRECRAWL_API_KEY?.trim();

  return {
    apiUrl: (saved?.apiUrl || envUrl || 'http://127.0.0.1:3002').replace(/\/$/, ''),
    apiKey: saved?.apiKey ?? envKey ?? '',
    enabled: saved?.enabled ?? true,
  };
}

export function redactFirecrawlConfig(cfg: FirecrawlConfig): Omit<FirecrawlConfig, 'apiKey'> & { hasApiKey: boolean } {
  return {
    apiUrl: cfg.apiUrl,
    enabled: cfg.enabled,
    hasApiKey: Boolean(cfg.apiKey && cfg.apiKey.trim().length > 0),
  };
}

export function saveFirecrawlConfig(config: Partial<FirecrawlConfig>, store?: JediStore): FirecrawlConfig {
  const s = store ?? getJediStore();
  const current = getFirecrawlConfig(s);
  const candidateUrl =
    (config.apiUrl !== undefined ? config.apiUrl : current.apiUrl).trim().replace(/\/$/, '') || 'http://127.0.0.1:3002';
  const safeApiUrl = validateSafeHttpUrl(candidateUrl, { allowLocal: true, label: 'URL Firecrawl' })
    .toString()
    .replace(/\/$/, '');
  const next: FirecrawlConfig = {
    apiUrl: safeApiUrl,
    apiKey: config.apiKey !== undefined ? config.apiKey.trim() : current.apiKey,
    enabled: config.enabled !== undefined ? Boolean(config.enabled) : current.enabled,
  };
  s.setSetting('firecrawl_config', next);
  return next;
}

export async function checkFirecrawlHealth(store?: JediStore): Promise<{
  reachable: boolean;
  apiUrl: string;
  enabled: boolean;
  detail: string;
}> {
  const cfg = getFirecrawlConfig(store);
  if (!cfg.enabled) {
    return { reachable: false, apiUrl: cfg.apiUrl, enabled: false, detail: 'Désactivé dans les réglages' };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1600);
  try {
    const safeApiUrl = validateSafeHttpUrl(cfg.apiUrl, { allowLocal: true, label: 'URL Firecrawl' });
    await assertResolvedHostIsSafe(safeApiUrl.hostname, { allowLocal: true });
    const resp = await fetch(safeApiUrl.toString(), { redirect: 'manual', signal: controller.signal });
    await resp.body?.cancel().catch(() => undefined);
    const reachable = resp.status < 500 && !(resp.status >= 300 && resp.status < 400);
    return {
      reachable,
      apiUrl: cfg.apiUrl,
      enabled: true,
      detail: reachable ? `Firecrawl local prêt (${cfg.apiUrl})` : `HTTP ${resp.status}`,
    };
  } catch {
    return {
      reachable: false,
      apiUrl: cfg.apiUrl,
      enabled: true,
      detail: `Non détecté sur ${cfg.apiUrl} (fallback HTTP/Advisories direct actif)`,
    };
  } finally {
    clearTimeout(timer);
  }
}

function stripHtmlToReadableText(html: string): { title: string; markdown: string } {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = (titleMatch?.[1] ?? 'Page Web').replace(/\s+/g, ' ').trim();
  const clean = html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<\/(p|div|h1|h2|h3|h4|li|tr|pre|code)>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
  return { title, markdown: clean.slice(0, 8000) };
}

async function assertPublicResearchUrl(rawUrl: string): Promise<string> {
  const safeUrl = validateSafeHttpUrl(rawUrl, { allowLocal: false, label: 'URL Deep Web' });
  await assertResolvedHostIsSafe(safeUrl.hostname, { allowLocal: false });
  return safeUrl.toString();
}

async function scrapeViaFirecrawl(url: string, cfg: FirecrawlConfig): Promise<DeepWebDocument | null> {
  let safeTargetUrl: string;
  try {
    safeTargetUrl = await assertPublicResearchUrl(url);
  } catch {
    return null;
  }
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (cfg.apiKey) headers.Authorization = `Bearer ${cfg.apiKey}`;

  for (const endpoint of [`${cfg.apiUrl}/v1/scrape`, `${cfg.apiUrl}/v2/scrape`]) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        redirect: 'manual',
        headers,
        body: JSON.stringify({ url: safeTargetUrl, formats: ['markdown'], onlyMainContent: true }),
        signal: controller.signal,
      });
      if (!resp.ok || (resp.status >= 300 && resp.status < 400)) {
        await resp.body?.cancel().catch(() => undefined);
        continue;
      }
      const rawText = await readResponseTextCapped(resp, 2 * 1024 * 1024);
      const json = JSON.parse(rawText) as {
        success?: boolean;
        data?: { markdown?: string; content?: string; metadata?: { title?: string; sourceURL?: string } };
      };
      const md = json.data?.markdown || json.data?.content || '';
      if (md.trim()) {
        return {
          url: json.data?.metadata?.sourceURL || safeTargetUrl,
          title: json.data?.metadata?.title || safeTargetUrl,
          markdown: md.slice(0, 10000),
          engine: 'firecrawl-local',
        };
      }
    } catch {
      // try next endpoint or fallback
    } finally {
      clearTimeout(timer);
    }
  }
  return null;
}

async function mapSiteViaFirecrawl(url: string, cfg: FirecrawlConfig, limit = 12): Promise<string[]> {
  let safeTargetUrl: string;
  try {
    safeTargetUrl = await assertPublicResearchUrl(url);
  } catch {
    return [];
  }
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (cfg.apiKey) headers.Authorization = `Bearer ${cfg.apiKey}`;

  for (const endpoint of [`${cfg.apiUrl}/v1/map`, `${cfg.apiUrl}/v2/map`]) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        redirect: 'manual',
        headers,
        body: JSON.stringify({ url: safeTargetUrl, limit }),
        signal: controller.signal,
      });
      if (!resp.ok || (resp.status >= 300 && resp.status < 400)) {
        await resp.body?.cancel().catch(() => undefined);
        continue;
      }
      const rawText = await readResponseTextCapped(resp, 1024 * 1024);
      const json = JSON.parse(rawText) as { links?: Array<string | { url?: string }> };
      const links = (json.links ?? [])
        .map((l) => (typeof l === 'string' ? l : l?.url || ''))
        .filter((u) => {
          try {
            validateSafeHttpUrl(u, { allowLocal: false, label: 'URL mappée' });
            return true;
          } catch {
            return false;
          }
        });
      if (links.length > 0) return links.slice(0, limit);
    } catch {
      // skip
    } finally {
      clearTimeout(timer);
    }
  }
  return [];
}

async function searchViaFirecrawl(query: string, cfg: FirecrawlConfig, limit = 5): Promise<DeepWebDocument[]> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (cfg.apiKey) headers.Authorization = `Bearer ${cfg.apiKey}`;

  for (const endpoint of [`${cfg.apiUrl}/v1/search`, `${cfg.apiUrl}/v2/search`]) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 7000);
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        redirect: 'manual',
        headers,
        body: JSON.stringify({ query, limit }),
        signal: controller.signal,
      });
      if (!resp.ok || (resp.status >= 300 && resp.status < 400)) {
        await resp.body?.cancel().catch(() => undefined);
        continue;
      }
      const rawText = await readResponseTextCapped(resp, 2 * 1024 * 1024);
      const json = JSON.parse(rawText) as {
        data?: Array<{ url?: string; title?: string; markdown?: string; description?: string }>;
      };
      if (Array.isArray(json.data) && json.data.length > 0) {
        return json.data
          .filter((d) => d.url)
          .slice(0, limit)
          .map((d) => ({
            url: String(d.url),
            title: String(d.title || d.url),
            markdown: String(d.markdown || d.description || '').slice(0, 6000),
            engine: 'firecrawl-local' as const,
          }));
      }
    } catch {
      // fallback below
    } finally {
      clearTimeout(timer);
    }
  }
  return [];
}

async function searchGitHubAdvisoriesFallback(query: string): Promise<DeepWebDocument[]> {
  const out: DeepWebDocument[] = [];
  const cleanQ = query.replace(/[^\w\s./-]/g, ' ').trim();
  if (!cleanQ) return out;

  // 1. Official GitHub Global Security Advisories (keyword / CVE)
  {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    try {
      const cveMatch = cleanQ.match(/CVE-\d{4}-\d{4,7}/i);
      const advUrl = cveMatch
        ? `https://api.github.com/advisories?cve_id=${encodeURIComponent(cveMatch[0].toUpperCase())}&per_page=3`
        : `https://api.github.com/advisories?affects=${encodeURIComponent(cleanQ.split(/\s+/)[0])}&per_page=3`;
      const resp = await fetch(advUrl, {
        redirect: 'manual',
        headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'Jedi-Security-Research/2.0' },
        signal: controller.signal,
      });
      if (resp.ok && !(resp.status >= 300 && resp.status < 400)) {
        const raw = await readResponseTextCapped(resp, 1024 * 1024);
        const items = JSON.parse(raw) as Array<{
          ghsa_id?: string;
          cve_id?: string;
          html_url?: string;
          summary?: string;
          description?: string;
          severity?: string;
        }>;
        if (Array.isArray(items)) {
          for (const it of items.slice(0, 3)) {
            if (!it.html_url) continue;
            out.push({
              url: it.html_url,
              title: `${it.cve_id || it.ghsa_id || 'Advisory'} (${it.severity || 'unknown'})`,
              markdown: `${it.summary || ''}\n\n${(it.description || '').slice(0, 2200)}`.trim(),
              engine: 'github-advisories',
            });
          }
        }
      } else {
        await resp.body?.cancel().catch(() => undefined);
      }
    } catch {
      // ignore offline/rate-limit
    } finally {
      clearTimeout(timer);
    }
  }

  // 2. GitHub Repository / PoC / Tool search fallback
  {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    try {
      const ghUrl = `https://api.github.com/search/repositories?q=${encodeURIComponent(cleanQ)}&per_page=3`;
      const resp = await fetch(ghUrl, {
        redirect: 'manual',
        headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'Jedi-Security-Research/2.0' },
        signal: controller.signal,
      });
      if (resp.ok && !(resp.status >= 300 && resp.status < 400)) {
        const raw = await readResponseTextCapped(resp, 1024 * 1024);
        const data = JSON.parse(raw) as {
          items?: Array<{ full_name?: string; html_url?: string; description?: string; stargazers_count?: number }>;
        };
        for (const item of (data.items ?? []).slice(0, 3)) {
          if (!item.html_url) continue;
          out.push({
            url: item.html_url,
            title: item.full_name || item.html_url,
            markdown: `${item.description || 'Dépôt GitHub'} (★ ${item.stargazers_count ?? 0})`,
            engine: 'direct-fetch',
          });
        }
      } else {
        await resp.body?.cancel().catch(() => undefined);
      }
    } catch {
      // ignore offline/rate-limit
    } finally {
      clearTimeout(timer);
    }
  }

  // 3. NIST NVD v2 keyword/CVE fallback
  {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    try {
      const nvdUrl = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(cleanQ)}&resultsPerPage=2`;
      const resp = await fetch(nvdUrl, {
        redirect: 'manual',
        headers: { 'User-Agent': 'Jedi-Security-Research/2.0' },
        signal: controller.signal,
      });
      if (resp.ok && !(resp.status >= 300 && resp.status < 400)) {
        const raw = await readResponseTextCapped(resp, 1024 * 1024);
        const data = JSON.parse(raw) as {
          vulnerabilities?: Array<{
            cve?: { id?: string; descriptions?: Array<{ lang?: string; value?: string }> };
          }>;
        };
        for (const item of data.vulnerabilities ?? []) {
          const id = item.cve?.id;
          if (!id) continue;
          const desc = item.cve?.descriptions?.find((d) => d.lang === 'en')?.value || '';
          out.push({
            url: `https://nvd.nist.gov/vuln/detail/${id}`,
            title: `NVD ${id}`,
            markdown: desc.slice(0, 2200),
            engine: 'nvd-api',
          });
        }
      } else {
        await resp.body?.cancel().catch(() => undefined);
      }
    } catch {
      // ignore offline/rate-limit
    } finally {
      clearTimeout(timer);
    }
  }

  return out;
}

export async function scrapeDirectUrl(url: string): Promise<DeepWebDocument | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const safeUrl = validateSafeHttpUrl(url, { allowLocal: false, label: 'URL Deep Web' });
    await assertResolvedHostIsSafe(safeUrl.hostname, { allowLocal: false });
    const resp = await fetch(safeUrl.toString(), {
      redirect: 'manual',
      headers: { 'User-Agent': 'Jedi-Security-Research/2.0' },
      signal: controller.signal,
    });
    if (!resp.ok || (resp.status >= 300 && resp.status < 400)) {
      await resp.body?.cancel().catch(() => undefined);
      return null;
    }
    const ctype = resp.headers.get('content-type') || '';
    const text = await readResponseTextCapped(resp, 2 * 1024 * 1024);
    if (ctype.includes('json')) {
      return { url: safeUrl.toString(), title: safeUrl.toString(), markdown: text.slice(0, 8000), engine: 'direct-fetch' };
    }
    const parsed = stripHtmlToReadableText(text);
    return { url: safeUrl.toString(), title: parsed.title, markdown: parsed.markdown, engine: 'direct-fetch' };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Distille plusieurs documents crawlés via un sous-agent LLM (sans jamais envoyer le code propriétaire de l'utilisateur)
 * afin d'éviter la saturation du contexte principal et de garantir des faits sourcés.
 */
async function distillDeepWebEvidence(params: {
  query: string;
  documents: DeepWebDocument[];
  providerId?: string;
  modelId?: string;
}): Promise<{ distilledBrief: string; keyFacts: DeepWebKeyFact[] } | null> {
  if (params.documents.length === 0 || !params.providerId || !params.modelId) return null;
  const snap = getProvidersSnapshot();
  const prov = snap.providers.find((p) => p.id === params.providerId);
  if (!prov?.configured) return null;

  const corpus = params.documents
    .slice(0, 5)
    .map((d, i) => `### DOC ${i + 1}: ${d.title}\nURL: ${d.url}\n${d.markdown.slice(0, 1800)}`)
    .join('\n\n');

  try {
    const res = await generateStructuredWithProvider<{
      distilledBrief?: string;
      keyFacts?: Array<{ fact?: string; url?: string }>;
    }>({
      providerId: params.providerId,
      modelId: params.modelId,
      prompt: `Synthétise uniquement les faits techniques vérifiés présents dans ces documents publics pour la requête "${params.query}".
Ne cite aucune URL qui ne figure pas dans les documents ci-dessous.
Réponds en JSON strict :
{
  "distilledBrief": "synthèse factuelle de 2-4 phrases en français (vecteurs, préconditions, versions, outils)",
  "keyFacts": [{ "fact": "fait technique court et vérifiable", "url": "URL exacte du document source" }]
}

DOCUMENTS :
${corpus}`,
      googleResponseSchema: {
        type: Type.OBJECT,
        properties: {
          distilledBrief: { type: Type.STRING },
          keyFacts: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                fact: { type: Type.STRING },
                url: { type: Type.STRING },
              },
              required: ['fact', 'url'],
            },
          },
        },
        required: ['distilledBrief', 'keyFacts'],
      },
    });

    const validUrls = new Set(params.documents.map((d) => d.url));
    const keyFacts = (res.keyFacts ?? [])
      .filter((k) => k.fact && k.url && validUrls.has(k.url))
      .slice(0, 6)
      .map((k) => ({ fact: String(k.fact), url: String(k.url) }));

    return {
      distilledBrief: String(res.distilledBrief || '').trim(),
      keyFacts,
    };
  } catch {
    return null;
  }
}

/**
 * Recherche Deep Web unifiée :
 * 1. Utilise Firecrawl local (`firecrawl-local`, défaut http://127.0.0.1:3002 : /search, /scrape, /map) s'il répond.
 * 2. Cascade parallèle GitHub Advisories + GitHub Repos + fetch HTTP direct si Firecrawl local est arrêté.
 * 3. Distillation optionnelle par sous-agent LLM en faits vérifiés et sourcés (zéro code propriétaire transmis).
 */
export async function runDeepWebResearch(params: {
  query?: string;
  urls?: string[];
  mapSiteUrl?: string;
  distill?: boolean;
  providerId?: string;
  modelId?: string;
  store?: JediStore;
}): Promise<DeepWebSearchResult> {
  const startedAt = Date.now();
  const cfg = getFirecrawlConfig(params.store);
  const warnings: string[] = [];
  const docs: DeepWebDocument[] = [];
  const seenUrls = new Set<string>();
  const pushDoc = (d: DeepWebDocument | null) => {
    if (!d || seenUrls.has(d.url)) return;
    seenUrls.add(d.url);
    docs.push(d);
  };

  let firecrawlReachable = false;
  if (cfg.enabled) {
    const health = await checkFirecrawlHealth(params.store);
    firecrawlReachable = health.reachable;
  }

  let mappedUrls: string[] | undefined;
  if (firecrawlReachable && params.mapSiteUrl && /^https?:\/\//i.test(params.mapSiteUrl)) {
    mappedUrls = await mapSiteViaFirecrawl(params.mapSiteUrl, cfg, 10);
  }

  // 1. Scrape explicit URLs in parallel (bounded to 5)
  const targetUrls = (params.urls ?? []).filter((u) => /^https?:\/\//i.test(u)).slice(0, 5);
  if (targetUrls.length > 0) {
    const scraped = await Promise.all(
      targetUrls.map(async (url) => {
        if (firecrawlReachable) {
          const fc = await scrapeViaFirecrawl(url, cfg);
          if (fc) return fc;
        }
        return scrapeDirectUrl(url);
      }),
    );
    for (const d of scraped) pushDoc(d);
  }

  // 2. Search query via Firecrawl local or public advisories + GitHub cascade
  const q = (params.query || '').trim();
  if (q) {
    if (firecrawlReachable) {
      const found = await searchViaFirecrawl(q, cfg, 5);
      for (const d of found) pushDoc(d);
    }
    if (docs.length === 0) {
      if (!firecrawlReachable) {
        warnings.push(`Firecrawl local non détecté sur ${cfg.apiUrl} — cascade GitHub Advisories & HTTP direct activée.`);
      }
      const fallbackDocs = await searchGitHubAdvisoriesFallback(q);
      for (const d of fallbackDocs) pushDoc(d);
      if (fallbackDocs.length === 0) {
        warnings.push('Aucun résultat retourné par les API publiques (mode hors-ligne ou rate-limit).');
      }
    }
  }

  let distilledBrief: string | undefined;
  let keyFacts: DeepWebKeyFact[] | undefined;
  if (params.distill !== false && docs.length > 0 && params.providerId && params.modelId) {
    const distilled = await distillDeepWebEvidence({
      query: q || targetUrls[0] || 'security advisory',
      documents: docs,
      providerId: params.providerId,
      modelId: params.modelId,
    });
    if (distilled) {
      distilledBrief = distilled.distilledBrief;
      keyFacts = distilled.keyFacts;
    }
  }

  return {
    query: q,
    engineUsed: firecrawlReachable ? 'firecrawl-local' : 'direct-fetch-fallback',
    firecrawlReachable,
    firecrawlUrl: cfg.apiUrl,
    documents: docs,
    mappedUrls,
    distilledBrief,
    keyFacts,
    durationMs: Date.now() - startedAt,
    warnings,
  };
}

