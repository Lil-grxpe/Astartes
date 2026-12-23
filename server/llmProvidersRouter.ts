import { GoogleGenAI, ThinkingLevel } from '@google/genai';
import { LLM_PROVIDERS } from '../src/data/llmProviders.ts';
import type { LlmModelInfo, LlmProviderInfo } from '../src/types/audit.ts';
import { getJediPreferences } from './settingsManager.ts';

let cachedProviders: LlmProviderInfo[] = structuredClone(LLM_PROVIDERS);
let lastSyncedAt: string | null = null;
let syncSource: 'curated-2026' | 'models.dev-live' = 'curated-2026';

export function getEffectiveOllamaBaseUrl(): string {
  try {
    const pref = getJediPreferences().ollamaBaseUrl;
    if (pref) return pref;
  } catch {
    // ignore store bootstrap fallback
  }
  return (process.env.OLLAMA_BASE_URL || '').trim().replace(/\/$/, '');
}

export function isProviderConfigured(provider: LlmProviderInfo): boolean {
  if (provider.id === 'ollama') {
    return Boolean(getEffectiveOllamaBaseUrl());
  }
  const val = process.env[provider.envVar];
  return Boolean(val && val.trim() !== '' && !val.startsWith('MY_'));
}

export function getProvidersSnapshot(): {
  providers: LlmProviderInfo[];
  lastSyncedAt: string | null;
  syncSource: 'curated-2026' | 'models.dev-live';
} {
  return {
    providers: cachedProviders.map((p) => ({
      ...p,
      configured: isProviderConfigured(p),
    })),
    lastSyncedAt,
    syncSource,
  };
}

export async function syncProvidersFromModelsDev(): Promise<{
  providers: LlmProviderInfo[];
  lastSyncedAt: string;
  syncSource: 'curated-2026' | 'models.dev-live';
  updatedCount: number;
}> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  let updatedCount = 0;

  try {
    const resp = await fetch('https://models.dev/api.json', {
      signal: controller.signal,
      headers: { Accept: 'application/json', 'User-Agent': 'sondelab-opencode-sync' },
    });

    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }

    const remoteData = (await resp.json()) as Record<
      string,
      {
        models?: Record<
          string,
          {
            id?: string;
            name?: string;
            reasoning?: boolean;
            tool_call?: boolean;
            structured_output?: boolean;
            release_date?: string;
            limit?: { context?: number; output?: number };
          }
        >;
      }
    >;

    const nextProviders = cachedProviders.map((provider) => {
      const remoteProvider = remoteData[provider.id];
      if (!remoteProvider?.models || typeof remoteProvider.models !== 'object') {
        return provider;
      }

      const existingIds = new Set(provider.models.map((m) => m.id));
      const merged: LlmModelInfo[] = [...provider.models];

      const remoteList = Object.entries(remoteProvider.models)
        .filter(([, m]) => m && typeof m === 'object' && m.id)
        .sort((a, b) => (b[1].release_date || '').localeCompare(a[1].release_date || ''))
        .slice(0, 8);

      for (const [key, rm] of remoteList) {
        const modelId = rm.id || key;
        if (existingIds.has(modelId)) continue;
        existingIds.add(modelId);
        merged.push({
          id: modelId,
          name: rm.name || modelId,
          contextWindow: rm.limit?.context ?? 128000,
          maxOutput: rm.limit?.output ?? 16384,
          capabilities: {
            reasoning: Boolean(rm.reasoning),
            code: true,
            structuredOutput: rm.structured_output !== false,
            local: provider.id === 'ollama',
          },
          tier: rm.reasoning ? 'flagship' : 'fast',
          releaseDate: rm.release_date,
        });
        updatedCount++;
      }

      return { ...provider, models: merged };
    });

    cachedProviders = nextProviders;
    lastSyncedAt = new Date().toISOString();
    syncSource = 'models.dev-live';
  } catch {
    lastSyncedAt = new Date().toISOString();
    syncSource = 'curated-2026';
  } finally {
    clearTimeout(timer);
  }

  return {
    ...getProvidersSnapshot(),
    lastSyncedAt: lastSyncedAt!,
    updatedCount,
  };
}

export function isLocalProvider(providerId: string): boolean {
  return providerId === 'ollama';
}

export function clampPromptToContextWindow(prompt: string, contextWindow: number): string {
  // Reserve ~30% for system instructions + model output; approx 3.8 chars/token
  const maxChars = Math.max(4000, Math.floor(contextWindow * 0.7 * 3.8));
  if (prompt.length <= maxChars) return prompt;
  const head = Math.floor(maxChars * 0.78);
  const tail = Math.floor(maxChars * 0.18);
  return `${prompt.slice(0, head)}\n\n… [contexte condensé pour respecter la fenêtre ${contextWindow} tokens] …\n\n${prompt.slice(-tail)}`;
}

export function extractJsonObject(raw: string): string {
  const trimmed = raw.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = (fenced?.[1] ?? trimmed).trim();
  const start = candidate.search(/[\[{]/);
  if (start === -1) return candidate;
  const open = candidate[start];
  const close = open === '{' ? '}' : ']';
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = start; i < candidate.length; i++) {
    const ch = candidate[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === open) depth++;
    else if (ch === close) {
      depth--;
      if (depth === 0) return candidate.slice(start, i + 1);
    }
  }
  return candidate.slice(start);
}

async function callOpenAiOrAnthropicRaw(params: {
  provider: LlmProviderInfo;
  model: LlmModelInfo;
  secret?: string;
  prompt: string;
  systemPrompt: string;
}): Promise<string> {
  const { provider, model, secret, prompt, systemPrompt } = params;
  const controller = new AbortController();
  // 55 s était trop court pour les modèles de raisonnement et les longs contextes
  // d'audit ; configurable via JEDI_LLM_TIMEOUT_MS.
  const llmTimeoutMs = Math.max(10_000, Number(process.env.JEDI_LLM_TIMEOUT_MS) || 300_000);
  const timer = setTimeout(() => controller.abort(), llmTimeoutMs);

  try {
    if (provider.apiFormat === 'anthropic') {
      const resp = await fetch(`${provider.baseUrl}/messages`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': secret!,
          'anthropic-version': '2023-06-01',
        },
        signal: controller.signal,
        body: JSON.stringify({
          model: model.id,
          max_tokens: Math.min(model.maxOutput, 16384),
          system: systemPrompt,
          messages: [
            {
              role: 'user',
              content: `${prompt}\n\nRéponds EXCLUSIVEMENT par un objet JSON valide sans texte ni markdown autour.`,
            },
          ],
        }),
      });
      if (!resp.ok) {
        const errBody = await resp.text();
        throw new Error(`Erreur ${provider.name} (${resp.status}): ${errBody.slice(0, 300)}`);
      }
      const json = (await resp.json()) as { content?: Array<{ text?: string }> };
      return json.content?.[0]?.text ?? '';
    }

    const baseUrl =
      provider.id === 'ollama'
        ? (getEffectiveOllamaBaseUrl() || provider.baseUrl).replace(/\/$/, '')
        : provider.baseUrl.replace(/\/$/, '');

    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (provider.id !== 'ollama' && secret) {
      headers['Authorization'] = `Bearer ${secret}`;
    }

    const resp = await fetch(`${baseUrl}/chat/completions`, {
      method: 'POST',
      headers,
      signal: controller.signal,
      body: JSON.stringify({
        model: model.id,
        messages: [
          { role: 'system', content: systemPrompt },
          { role: 'user', content: prompt },
        ],
        ...(model.capabilities.structuredOutput ? { response_format: { type: 'json_object' } } : {}),
      }),
    });

    if (!resp.ok) {
      const errBody = await resp.text();
      throw new Error(`Erreur ${provider.name} (${resp.status}): ${errBody.slice(0, 300)}`);
    }

    const json = (await resp.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    return json.choices?.[0]?.message?.content ?? '';
  } catch (err: unknown) {
    if (
      err instanceof Error &&
      (err.name === 'AbortError' || /aborted/i.test(err.message))
    ) {
      throw new Error(
        `Délai LLM dépassé (${Math.round(llmTimeoutMs / 1000)} s) pour ${provider.name} / ${model.id}. Réessaie ou choisis un modèle plus rapide.`,
      );
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export async function generateStructuredWithProvider<T>(params: {
  providerId: string;
  modelId: string;
  prompt: string;
  googleResponseSchema: Record<string, unknown>;
}): Promise<T> {
  const provider =
    cachedProviders.find((p) => p.id === params.providerId) ?? cachedProviders[0];
  const model =
    provider.models.find((m) => m.id === params.modelId) ?? provider.models[0];

  const boundedPrompt = clampPromptToContextWindow(params.prompt, model.contextWindow);

  if (provider.apiFormat === 'google') {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
      throw new Error(
        `Variable serveur ${provider.envVar} absente ou non configurée dans Settings > Secrets.`,
      );
    }

    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });

    const isGemini4 = model.id.startsWith('gemini-4');
    const response = await ai.models.generateContent({
      model: model.id,
      contents: boundedPrompt,
      config: {
        ...(isGemini4 ? { thinkingConfig: { thinkingLevel: ThinkingLevel.HIGH } } : {}),
        responseMimeType: 'application/json',
        responseSchema: params.googleResponseSchema,
      },
    });

    const text = (response.text ?? '').trim();
    if (!text) {
      throw new Error(`Réponse vide du modèle ${model.id}.`);
    }
    return JSON.parse(extractJsonObject(text)) as T;
  }

  const secret = process.env[provider.envVar];
  if (provider.id !== 'ollama' && (!secret || secret.trim() === '' || secret.startsWith('MY_'))) {
    throw new Error(
      `Le fournisseur "${provider.name}" requiert la variable d'environnement serveur ${provider.envVar}. Ajoutez-la dans Settings > Secrets ou sélectionnez Google Gemini (actif par défaut).`,
    );
  }

  const rawText = await callOpenAiOrAnthropicRaw({
    provider,
    model,
    secret,
    prompt: boundedPrompt,
    systemPrompt: 'Tu es un auditeur logiciel senior. Réponds uniquement avec du JSON strictement valide.',
  });

  if (!rawText.trim()) {
    throw new Error(`Réponse vide de ${provider.name} (${model.id}).`);
  }

  try {
    return JSON.parse(extractJsonObject(rawText)) as T;
  } catch (parseErr) {
    // 1-shot automatic JSON repair turn so smaller/local models don't break pipelines on trailing commas or unescaped quotes
    const repairRaw = await callOpenAiOrAnthropicRaw({
      provider,
      model,
      secret,
      systemPrompt: 'Tu es un validateur JSON strict. Corrige le JSON cassé en un objet JSON valide sans rien inventer.',
      prompt: `Le JSON précédent est invalide (${parseErr instanceof Error ? parseErr.message : 'syntax error'}). Répare-le et renvoie EXCLUSIVEMENT un objet JSON valide :\n\n${rawText.slice(0, 12000)}`,
    });
    return JSON.parse(extractJsonObject(repairRaw)) as T;
  }
}

export async function generateStructuredWithResilience<T>(params: {
  providerId: string;
  modelId: string;
  fallbackProviderId?: string;
  fallbackModelId?: string;
  prompt: string;
  googleResponseSchema: Record<string, unknown>;
  allowExternalFallback?: boolean;
}): Promise<{
  data: T;
  providerUsed: string;
  modelUsed: string;
  usedFallback: boolean;
}> {
  try {
    const data = await generateStructuredWithProvider<T>(params);
    return {
      data,
      providerUsed: params.providerId,
      modelUsed: params.modelId,
      usedFallback: false,
    };
  } catch (primaryErr) {
    // Never silently send local/Ollama payloads to an external cloud provider unless explicitly allowed
    if (isLocalProvider(params.providerId) && !params.allowExternalFallback) {
      throw primaryErr;
    }

    const candidates: Array<{ providerId: string; modelId: string }> = [];
    if (params.fallbackProviderId && params.fallbackModelId) {
      candidates.push({ providerId: params.fallbackProviderId, modelId: params.fallbackModelId });
    }
    const configuredAlt = cachedProviders.find(
      (p) => p.id !== params.providerId && isProviderConfigured(p) && p.models.length > 0,
    );
    if (configuredAlt) {
      candidates.push({ providerId: configuredAlt.id, modelId: configuredAlt.models[0].id });
    }

    for (const cand of candidates) {
      try {
        const data = await generateStructuredWithProvider<T>({
          providerId: cand.providerId,
          modelId: cand.modelId,
          prompt: params.prompt,
          googleResponseSchema: params.googleResponseSchema,
        });
        return {
          data,
          providerUsed: cand.providerId,
          modelUsed: cand.modelId,
          usedFallback: true,
        };
      } catch {
        // try next fallback candidate
      }
    }

    throw primaryErr;
  }
}

