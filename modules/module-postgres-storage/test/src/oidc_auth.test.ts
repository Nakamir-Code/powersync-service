import * as lib_postgres from '@powersync/lib-service-postgres';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { env } from './env.js';

describe('OIDC sign-in', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  test('connects with a token from the OIDC endpoint as the password', async () => {
    const uri = new URL(env.PG_STORAGE_TEST_URL);
    const token = decodeURIComponent(uri.password);
    uri.password = '';

    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ access_token: token, expires_in: 3600 })));
    vi.stubGlobal('fetch', fetchMock);

    await using db = new lib_postgres.DatabaseClient({
      config: lib_postgres.normalizeConnectionConfig({
        type: 'postgresql',
        uri: uri.toString(),
        sslmode: 'disable',
        oidc: { token_url: 'https://idp.example/token' }
      }),
      applicationName: 'oidc-test'
    });

    const pooled = await db.query({ statement: 'SELECT 1 AS one' });
    expect(pooled.rows).toHaveLength(1);
    await db.lockConnection(async (connection) => {
      await connection.query({ statement: 'SELECT 1' });
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
