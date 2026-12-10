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

import "reflect-metadata";
import { 
  Env, THREAT_MODEL_VERSION, OPERATOR_TRUST_VERSION
} from "./types";
import { ScheduledEvent, ExecutionContext, MessageBatch } from "@cloudflare/workers-types/experimental";
import {
  MERKLE_TREE_VERSION,
  MAX_MERKLE_TREE_SIZE,
  MAX_PROOF_SIBLINGS,
  MAX_EXPORT_CERTIFICATES,
  DNS_MAX_NAME_LENGTH,
  DNS_MAX_LABEL_LENGTH,
} from './config/constants';
import { runCron } from './jobs/cron';
import { cronStatus } from './jobs/cron-status';
import { queueVerification, VerifyMessage } from './jobs/validator';
import {
  handlePublicRoutes,
  handleCertificateRoutes,
  handleAuditRoutes,
  handleTransparencyRoutes,
  handleExportRoutes,
  handleFeedRoutes
} from './routes';
import { handleV2, V2_PREFIX } from './api-v2';


/** Service status, including each cron step's latest outcome. Error text stays in the logs. */
async function handleHealth(env: Env, corsHeaders: Record<string, string>): Promise<Response> {
  let cron: unknown;
  let status = "ok";
  try {
    const steps = await cronStatus(env);
    if (steps.some(s => s.consecutive_failures > 0)) status = "degraded";
    cron = steps.map(s => ({
      step: s.step, lastRunAt: s.last_run_at, lastSuccessAt: s.last_success_at,
      consecutiveFailures: s.consecutive_failures
    }));
  } catch {
    status = "degraded";
    cron = "unavailable";
  }
  return new Response(JSON.stringify({
    status,
    timestamp: new Date().toISOString(),
    cron,
    threatModelVersion: THREAT_MODEL_VERSION,
    operatorTrustVersion: OPERATOR_TRUST_VERSION,
    merkleTreeVersion: MERKLE_TREE_VERSION,
    canonicalization: "RFC8785-JCS",
    limits: {
      maxTreeSize: MAX_MERKLE_TREE_SIZE,
      maxProofSiblings: MAX_PROOF_SIBLINGS,
      maxExportCertificates: MAX_EXPORT_CERTIFICATES,
      maxDomainLength: DNS_MAX_NAME_LENGTH,
      maxLabelLength: DNS_MAX_LABEL_LENGTH
    }
  }), {
    status: 200,
    headers: { ...corsHeaders, "Content-Type": "application/json" }
  });
}

/** The unversioned routes (also what /api/v2 requests run through). */
async function route(request: Request, env: Env, corsHeaders: Record<string, string>): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname === "/health" || url.pathname === "/api/health") {
    return handleHealth(env, corsHeaders);   // never throws
  }
  return await handlePublicRoutes(request, env, corsHeaders)
    ?? await handleCertificateRoutes(request, env, corsHeaders)
    ?? await handleAuditRoutes(request, env, corsHeaders)
    ?? await handleTransparencyRoutes(request, env, corsHeaders)
    ?? await handleExportRoutes(request, env, corsHeaders)
    ?? await handleFeedRoutes(request, env, corsHeaders)
    ?? new Response("Not Found", { status: 404, headers: corsHeaders });
}

// ============================================================
// MAIN EXPORT DEFAULT HANDLER
// ============================================================

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      if (url.pathname === V2_PREFIX || url.pathname.startsWith(V2_PREFIX + "/")) {
        return await handleV2(request, corsHeaders, r => route(r, env, corsHeaders));
      }
      return await route(request, env, corsHeaders);
    } catch (e: unknown) {
      // Details go to the logs, not to clients.
      const errorId = crypto.randomUUID();
      console.error(`Error ${errorId}:`, e);
      return new Response(
        JSON.stringify({ error: "Internal error", errorId }),
        { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }
  },

  async scheduled(event: ScheduledEvent, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(runCron(env, event.cron));
  },

  /** Per-CA checks queued by the cron job (VERIFY_QUEUE). A failed check is retried by the queue. */
  async queue(batch: MessageBatch<VerifyMessage>, env: Env): Promise<void> {
    for (const message of batch.messages) {
      try {
        await queueVerification(env, message.body);
        message.ack();
      } catch (e) {
        console.error(`Queued verification of CA ${message.body?.caId} failed:`, e);
        message.retry();
      }
    }
  }
};