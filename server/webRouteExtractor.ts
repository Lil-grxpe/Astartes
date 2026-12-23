import type { SoftwareProject, WebRouteEndpoint } from '../src/types/architecture.ts';

export interface DetectedWebRoute {
  method: string;
  path: string;
  handler: string;
  file: string;
  framework: string;
  authHints: string[];
  authGuarded: boolean;
}

function inferAuthHints(content: string): string[] {
  const hints: string[] = [];
  if (/jwt|jsonwebtoken|jose/i.test(content)) hints.push('JWT');
  if (/getSession|session|cookie/i.test(content)) hints.push('Session');
  if (/bearer|authorization|api[-_]?key/i.test(content)) hints.push('Bearer/API-Key');
  if (/oauth|passport|csrf/i.test(content)) hints.push('OAuth/CSRF');
  if (/requireAuth|isAuthenticated|verifyToken|authMiddleware|Depends\(/i.test(content)) hints.push('Middleware Auth');
  return hints;
}

/**
 * Extracts HTTP / API routes from source files (Express, Fastify, Next.js App Router,
 * FastAPI, Flask, Go Gin/Chi) or OpenAPI/Swagger specs to enrich Atlas Web surface mapping.
 */
export function extractWebRoutesFromFiles(
  files: Array<{ path: string; content: string }>,
): { routes: DetectedWebRoute[]; openApiSpec: boolean; frameworks: string[] } {
  const routes: DetectedWebRoute[] = [];
  const seen = new Set<string>();
  const frameworks = new Set<string>();
  let openApiSpec = false;

  const addRoute = (r: DetectedWebRoute) => {
    const key = `${r.method.toUpperCase()} ${r.path} @ ${r.file}`;
    if (seen.has(key)) return;
    seen.add(key);
    frameworks.add(r.framework);
    routes.push({ ...r, method: r.method.toUpperCase() });
  };

  for (const file of files) {
    const p = file.path.replace(/\\/g, '/');
    const content = file.content || '';
    const authHints = inferAuthHints(content);
    const authGuarded = authHints.length > 0;

    // 1. OpenAPI / Swagger JSON
    if (/openapi|swagger/i.test(p) || /"openapi"\s*:\s*"3\.|"swagger"\s*:\s*"2\./.test(content)) {
      try {
        const spec = JSON.parse(content) as {
          paths?: Record<string, Record<string, { operationId?: string; summary?: string; security?: unknown[] }>>;
        };
        if (spec.paths && typeof spec.paths === 'object') {
          openApiSpec = true;
          for (const [routePath, methods] of Object.entries(spec.paths)) {
            if (!methods || typeof methods !== 'object') continue;
            for (const [method, meta] of Object.entries(methods)) {
              if (!/^(get|post|put|patch|delete|options|head)$/i.test(method)) continue;
              const sec = Array.isArray(meta?.security) && meta.security.length > 0;
              addRoute({
                method,
                path: routePath,
                handler: meta?.operationId || meta?.summary || 'openapi_op',
                file: p,
                framework: 'OpenAPI',
                authHints: sec ? ['OpenAPI Security'] : [],
                authGuarded: sec,
              });
            }
          }
        }
      } catch {
        // Fallback YAML-like OpenAPI path scan
        const yamlPathRe = /^\s{2}(\/[^\s:]+):\s*$/gm;
        let ym: RegExpExecArray | null;
        while ((ym = yamlPathRe.exec(content)) !== null) {
          openApiSpec = true;
          addRoute({
            method: 'GET',
            path: ym[1],
            handler: 'openapi_endpoint',
            file: p,
            framework: 'OpenAPI YAML',
            authHints,
            authGuarded,
          });
        }
      }
    }

    // 2. Express / Fastify / Hono / Koa router patterns
    const expressRe =
      /\b(?:app|router|server|route)\.(get|post|put|patch|delete|all)\s*\(\s*['"`]([^'"`]+)['"`]\s*,\s*([^)]*)/gi;
    let m: RegExpExecArray | null;
    while ((m = expressRe.exec(content)) !== null) {
      const snippet = m[3] || '';
      const fnMatch = snippet.match(/([a-zA-Z_$][a-zA-Z0-9_$]*)\s*$/);
      const localAuth = inferAuthHints(snippet);
      addRoute({
        method: m[1],
        path: m[2],
        handler: fnMatch?.[1] || 'inline_handler',
        file: p,
        framework: 'Express/Fastify',
        authHints: localAuth.length > 0 ? localAuth : authHints,
        authGuarded: localAuth.length > 0 || authGuarded,
      });
    }

    // 3. Python FastAPI / Flask decorators
    const pyRe = /@(?:app|router|bp)\.(get|post|put|patch|delete|route)\s*\(\s*['"]([^'"]+)['"][^\n]*\n\s*(?:async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)/gi;
    while ((m = pyRe.exec(content)) !== null) {
      addRoute({
        method: m[1] === 'route' ? 'GET' : m[1],
        path: m[2],
        handler: m[3],
        file: p,
        framework: 'FastAPI/Flask',
        authHints,
        authGuarded,
      });
    }

    // 4. Go Gin / Chi / Fiber
    const goRe = /\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Delete)\s*\(\s*"([^"]+)"\s*,\s*([a-zA-Z0-9_.]+)/g;
    while ((m = goRe.exec(content)) !== null) {
      addRoute({
        method: m[1],
        path: m[2],
        handler: m[3],
        file: p,
        framework: 'Go HTTP',
        authHints,
        authGuarded,
      });
    }

    // 5. Next.js App Router route.ts
    if (/\/route\.(ts|tsx|js|jsx)$/i.test(p)) {
      const nextExportRe = /export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b/g;
      const routePath = p.replace(/^.*\/app/, '').replace(/\/route\.(ts|tsx|js|jsx)$/i, '') || '/';
      while ((m = nextExportRe.exec(content)) !== null) {
        addRoute({
          method: m[1],
          path: routePath,
          handler: m[1],
          file: p,
          framework: 'Next.js App Router',
          authHints,
          authGuarded,
        });
      }
    }
  }

  return { routes: routes.slice(0, 120), openApiSpec, frameworks: Array.from(frameworks) };
}

export function attachWebSurfaceToProject(
  project: SoftwareProject,
  files: Array<{ path: string; content: string }>,
): SoftwareProject {
  const { routes, openApiSpec, frameworks } = extractWebRoutesFromFiles(files);
  if (routes.length === 0) return project;

  const endpoints: WebRouteEndpoint[] = routes.map((r) => ({
    method: r.method,
    path: r.path,
    handlerName: r.handler,
    filePath: r.file,
    framework: r.framework,
    authHints: r.authHints,
    authGuarded: r.authGuarded,
  }));

  return {
    ...project,
    webSurface: {
      frameworks: frameworks.length > 0 ? frameworks : ['HTTP/OpenAPI'],
      routes: endpoints,
      openApiSpec,
    },
    carteMeta: project.carteMeta
      ? {
          ...project.carteMeta,
          webSurface: {
            routesCount: routes.length,
            routes: routes.map((r) => ({
              method: r.method,
              path: r.path,
              handler: r.handler,
              file: r.file,
              authGuarded: r.authGuarded,
            })),
            openApiSpec,
          },
        }
      : undefined,
  };
}
