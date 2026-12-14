import Redis from 'ioredis';
import { Redis as UpstashRedis } from '@upstash/redis';

const windowSeconds = Number(process.env.DURTONE_RATE_LIMIT_WINDOW_SECONDS ?? 60);
const maxRequests = Number(process.env.DURTONE_RATE_LIMIT_MAX ?? 120);
let localRedis: Redis | undefined;
let upstashRedis: UpstashRedis | undefined;
let warnedNoRedis = false;

function getRedis() {
  if (process.env.UPSTASH_REDIS_REST_URL && process.env.UPSTASH_REDIS_REST_TOKEN) {
    upstashRedis ??= UpstashRedis.fromEnv();
    return upstashRedis;
  }
  if (process.env.REDIS_URL) {
    localRedis ??= new Redis(process.env.REDIS_URL, { maxRetriesPerRequest: 1, lazyConnect: true });
    return localRedis;
  }
  return undefined;
}

export async function allowRequest(key: string) {
  const redis = getRedis();
  if (!redis) {
    if (!warnedNoRedis) {
      warnedNoRedis = true;
      console.warn('rateLimit: no Redis configured, allowing all requests unthrottled (fail-open)');
    }
    return true;
  }

  const bucket = `durtone:ratelimit:${windowSeconds}:${key}`;
  if (redis instanceof UpstashRedis) {
    // Pipeline INCR+EXPIRE para atomicidade — evita race condition onde
    // crash entre INCR e EXPIRE deixa key sem expiração.
    const [count] = await redis.pipeline()
      .incr(bucket)
      .expire(bucket, windowSeconds)
      .exec() as [number];
    return count <= maxRequests;
  }

  if (redis.status === 'wait') await redis.connect();
  // Lua script para atomicidade INCR+EXPIRE no ioredis
  const luaScript = `
    local count = redis.call('INCR', KEYS[1])
    if count == 1 then
      redis.call('EXPIRE', KEYS[1], ARGV[1])
    end
    return count
  `;
  const count = (await redis.eval(luaScript, 1, bucket, windowSeconds)) as number;
  return count <= maxRequests;
}

export async function closeRateLimit() {
  if (localRedis) await localRedis.quit();
  localRedis = undefined;
  upstashRedis = undefined;
}
