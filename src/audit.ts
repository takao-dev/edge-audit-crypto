import { computeHash } from './crypto.js';

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = unknown>(): Promise<T | null>;
  run(): Promise<{ meta: { changes: number; last_row_id: number } }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

export interface AuditEnvLike {
  DB?: D1DatabaseLike;
}

export interface AuditExecutionContextLike {
  get(key: 'user'): { id?: number } | undefined;
  env: AuditEnvLike;
  executionCtx?: {
    waitUntil?(promise: Promise<unknown>): void;
  };
}

export type AuditLogHashRecord = {
  user_id: number;
  facility_id: number;
  action: string;
  target_table?: string | null;
  target_id?: number | null;
  old_value?: string | null;
  new_value?: string | null;
  previous_hash?: string | null;
  current_hash?: string | null;
  created_at?: Date | string;
};

export const buildAuditLogHashInput = (record: AuditLogHashRecord): string => {
  return JSON.stringify([
    'edge-audit-chain-v2',
    record.previous_hash ?? 'genesis',
    record.user_id,
    record.facility_id,
    record.action,
    record.target_table ?? null,
    record.target_id ?? null,
    record.old_value ?? null,
    record.new_value ?? null,
  ]);
};

export const buildAuditLogHashInputV3 = (record: AuditLogHashRecord & { created_at: Date | string }): string => {
  const createdAt = record.created_at instanceof Date ? record.created_at.toISOString() : record.created_at;
  if (typeof createdAt !== 'string' || !createdAt) throw new Error('Audit timestamp must be a non-empty string');
  return JSON.stringify([
    'edge-audit-chain-v3',
    record.previous_hash ?? 'genesis',
    record.user_id,
    record.facility_id,
    record.action,
    record.target_table ?? null,
    record.target_id ?? null,
    record.old_value ?? null,
    record.new_value ?? null,
    createdAt,
  ]);
};

export const computeAuditLogCurrentHash = async (record: AuditLogHashRecord): Promise<string> => {
  if (record.created_at === undefined) return `v2_${await computeHash(buildAuditLogHashInput(record))}`;
  return `v3_${await computeHash(buildAuditLogHashInputV3(record as AuditLogHashRecord & { created_at: Date | string }))}`;
};

export type AuditLogWriteParams = {
  facilityId: number;
  action: string;
  targetTable: string;
  targetId?: number;
  oldValue?: unknown;
  newValue?: unknown;
  valuesAreSerialized?: boolean;
};

export type AuditLogWriteResult = {
  id: number;
  created_at: string;
  current_hash: string;
};

const serializeAuditValue = (value: unknown, valuesAreSerialized: boolean): string => {
  if (value === undefined) return '';
  if (valuesAreSerialized && typeof value === 'string') return value;
  return JSON.stringify(value);
};

/**
 * Appends an audit log through an optimistic compare-and-set (CAS) query
 * against the tenant/facility's current chain head on Cloudflare D1 / SQLite.
 */
export async function appendAuditLog(
  env: AuditEnvLike,
  userId: number,
  params: AuditLogWriteParams
): Promise<AuditLogWriteResult> {
  if (!env.DB || typeof env.DB.prepare !== 'function') {
    throw new Error('D1 database binding is required for audit logging.');
  }
  if (!Number.isSafeInteger(userId) || userId <= 0 || !Number.isSafeInteger(params.facilityId) || params.facilityId <= 0) {
    throw new Error('Valid user and facility IDs are required for audit logging');
  }
  if (typeof params.action !== 'string' || !params.action || typeof params.targetTable !== 'string' || !params.targetTable) {
    throw new Error('Audit action and target table must be non-empty strings');
  }

  const oldValStr = serializeAuditValue(params.oldValue, params.valuesAreSerialized === true);
  const newValStr = serializeAuditValue(params.newValue, params.valuesAreSerialized === true);
  const oldStoredValue = oldValStr || null;
  const newStoredValue = newValStr || null;

  const appendStatement =
    'INSERT INTO "AuditLog" ' +
    '("user_id", "facility_id", "action", "target_table", "target_id", ' +
    '"old_value", "new_value", "created_at", "previous_hash", "current_hash") ' +
    'SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ? ' +
    'WHERE COALESCE(' +
    '(SELECT "current_hash" FROM "AuditLog" WHERE "facility_id" = ? ORDER BY "id" DESC LIMIT 1), ' +
    "'genesis') = ?";

  for (let attempt = 0; attempt < 8; attempt += 1) {
    const lastLog = await env.DB.prepare(
      'SELECT "current_hash" AS current_hash ' +
        'FROM "AuditLog" WHERE "facility_id" = ? ORDER BY "id" DESC LIMIT 1'
    )
      .bind(params.facilityId)
      .first<{ current_hash: string | null }>();

    const previousHash = lastLog?.current_hash ?? 'genesis';
    if (previousHash !== 'genesis' && !/^v[23]_[0-9a-f]{64}$/.test(previousHash) && !/^[0-9a-f]{64}$/.test(previousHash)) {
      throw new Error('Audit chain head has an unsupported hash format');
    }
    const createdAt = new Date().toISOString();
    const currentHash = await computeAuditLogCurrentHash({
      user_id: userId,
      facility_id: params.facilityId,
      action: params.action,
      target_table: params.targetTable,
      target_id: params.targetId,
      old_value: oldStoredValue,
      new_value: newStoredValue,
      previous_hash: previousHash,
      created_at: createdAt,
    });

    const result = await env.DB.prepare(appendStatement)
      .bind(
        userId,
        params.facilityId,
        params.action,
        params.targetTable,
        params.targetId ?? null,
        oldStoredValue,
        newStoredValue,
        createdAt,
        previousHash,
        currentHash,
        params.facilityId,
        previousHash
      )
      .run();

    if (result.meta.changes === 1) {
      const inserted = await env.DB.prepare(
        'SELECT "id" AS id, "created_at" AS created_at FROM "AuditLog" ' +
          'WHERE "facility_id" = ? AND "current_hash" = ? ORDER BY "id" DESC LIMIT 1'
      )
        .bind(params.facilityId, currentHash)
        .first<{ id: number; created_at: string }>();

      return {
        id: inserted?.id ?? result.meta.last_row_id,
        created_at: inserted?.created_at ?? createdAt,
        current_hash: currentHash,
      };
    }
  }

  throw new Error('Could not append the audit chain for facility ' + params.facilityId + '.');
}

export function writeAuditLog(c: AuditExecutionContextLike, params: AuditLogWriteParams) {
  const user = c.get('user');
  if (!user || !user.id || !params.facilityId) return;

  try {
    const ctx = c.executionCtx;
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(
        appendAuditLog(c.env, user.id, params).catch((error: unknown) => {
          console.error('[writeAuditLog] Failed to append audit log:', error);
        })
      );
      return;
    }
  } catch {
    // Falls back to direct execution if context has no ExecutionContext
  }

  appendAuditLog(c.env, user.id, params).catch((error: unknown) => {
    console.error('[writeAuditLog] Failed to append audit log in fallback:', error);
  });
}
