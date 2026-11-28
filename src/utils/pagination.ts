/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

export const MAX_PAGE_SIZE = 100;
const MAX_PAGE = 1_000_000;

function intParam(value: string | null, fallback: number): number {
  if (value === null || !/^\d{1,9}$/.test(value.trim())) return fallback;
  return parseInt(value, 10);
}

/**
 * Sanitised page/limit and the matching SQL offset. Non-numeric or
 * out-of-range input falls back to defaults instead of producing NaN, and the
 * offset is computed from the CLAMPED limit.
 */
export function pagination(page: unknown, limit: unknown, defaultLimit = 50): { page: number; limit: number; offset: number } {
  const p = Math.min(Math.max(1, typeof page === "number" && Number.isFinite(page) ? Math.floor(page) : 1), MAX_PAGE);
  const l = Math.min(Math.max(1, typeof limit === "number" && Number.isFinite(limit) ? Math.floor(limit) : defaultLimit), MAX_PAGE_SIZE);
  return { page: p, limit: l, offset: (p - 1) * l };
}

export function paginationFromURL(url: URL, defaultLimit = 50): { page: number; limit: number; offset: number } {
  return pagination(intParam(url.searchParams.get("page"), 1), intParam(url.searchParams.get("limit"), defaultLimit), defaultLimit);
}
