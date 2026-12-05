/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

// ============================================================
// /api/v2: THE STABLE, DOCUMENTED API
// ============================================================
//
// schemas/openapi.json is the single list of what /api/v2 offers: a request
// whose path and method aren't in it gets a JSON 404 (or 405), so nothing
// undocumented becomes part of the stable surface by accident. Listed
// requests run through the same handlers as /api, with the few differences
// that v2 promises (consistency_proof as an object everywhere), and every
// response carries OpenAuthority-API-Version: 2.

import openapi from "../schemas/openapi.json";
import certificate from "../schemas/certificate.schema.json";
import checkpoint from "../schemas/checkpoint.schema.json";
import error from "../schemas/error.schema.json";
import evidence from "../schemas/evidence.schema.json";
import logEntry from "../schemas/log-entry.schema.json";
import precheck from "../schemas/precheck.schema.json";
import release from "../schemas/release.schema.json";
import releaseSummary from "../schemas/release-summary.schema.json";
import treeHead from "../schemas/tree-head.schema.json";

export const V2_PREFIX = "/api/v2";
export const API_VERSION_HEADER = "OpenAuthority-API-Version";

export const SCHEMAS: Record<string, unknown> = {
  certificate, checkpoint, error, evidence, "log-entry": logEntry, precheck, release,
  "release-summary": releaseSummary, "tree-head": treeHead
};

interface Route { template: string; pattern: RegExp; methods: Set<string> }

/** The spec's paths as patterns: "{id}" matches one non-empty path segment (or part of one). */
export const V2_ROUTES: Route[] = Object.entries(openapi.paths as Record<string, object>).map(([template, ops]) => ({
  template,
  pattern: new RegExp("^" + template.split(/\{[^}]+\}/).map(s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[^/]+") + "$"),
  methods: new Set(Object.keys(ops).map(m => m.toUpperCase()))
}));

export function matchV2Route(path: string): Route | undefined {
  return V2_ROUTES.find(r => r.pattern.test(path));
}

type Dispatch = (request: Request) => Promise<Response>;

function json(body: unknown, status: number, corsHeaders: Record<string, string>, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status, headers: { ...corsHeaders, "Content-Type": "application/json", [API_VERSION_HEADER]: "2", ...extra }
  });
}

/** Answer a request under /api/v2, running listed ones through `dispatch` as their /api equivalent. */
export async function handleV2(request: Request, corsHeaders: Record<string, string>, dispatch: Dispatch): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.slice(V2_PREFIX.length) || "/";
  const route = matchV2Route(path);
  if (!route) return json({ error: "Not found" }, 404, corsHeaders);
  if (!route.methods.has(request.method)) {
    return json({ error: "Method not allowed" }, 405, corsHeaders, { Allow: [...route.methods].join(", ") });
  }

  const cacheable = { "Cache-Control": "public, max-age=3600" };
  if (route.template === "/openapi.json") return json(openapi, 200, corsHeaders, cacheable);
  // Each schema is served as /schemas/<name>.schema.json (its $id) and as /schemas/<name>.json
  if (route.template === "/schemas/{name}.schema.json" || route.template === "/schemas/{name}.json") {
    const suffix = route.template === "/schemas/{name}.json" ? ".json" : ".schema.json";
    const name = path.slice("/schemas/".length, -suffix.length);
    const schema = Object.hasOwn(SCHEMAS, name) ? SCHEMAS[name] : undefined;
    return schema ? json(schema, 200, corsHeaders, { ...cacheable, "Content-Type": "application/schema+json" })
                  : json({ error: "Schema not found" }, 404, corsHeaders);
  }

  const inner = new URL(url);
  inner.pathname = "/api" + path;
  let res = await dispatch(new Request(inner, request));

  // The unversioned single-checkpoint route returns consistency_proof as stored (a JSON string)
  if (route.template === "/transparency/checkpoint/{id}" && res.status === 200) {
    const body = await res.json<Record<string, unknown>>();
    if (typeof body.consistency_proof === "string") body.consistency_proof = JSON.parse(body.consistency_proof);
    res = new Response(JSON.stringify(body, null, 2), res);
  }

  const headers = new Headers(res.headers);
  headers.set(API_VERSION_HEADER, "2");
  // Errors the handlers answer in plain text become JSON, as v2 promises
  if (res.status >= 400 && !String(headers.get("Content-Type")).startsWith("application/json")) {
    headers.set("Content-Type", "application/json");
    return new Response(JSON.stringify({ error: (await res.text()) || `HTTP ${res.status}` }), { status: res.status, headers });
  }
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}
