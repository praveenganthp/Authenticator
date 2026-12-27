import { Controller, Get } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { DbService } from '../../database/db.service';
import { RateLimiterService } from './rate-limiter.service';

@ApiTags('Monitoring')
@Controller('health')
export class MonitoringController {
  constructor(
    private readonly db: DbService,
    private readonly rateLimiter: RateLimiterService,
  ) {}

  @Get()
  @ApiOperation({ summary: 'Service liveness and dependency readiness probe (zero PII)' })
  async health(): Promise<{
    status: 'ok' | 'degraded';
    service: string;
    dependencies: { postgres: boolean; redis: boolean };
    timestamp: string;
  }> {
    const [postgres, redis] = await Promise.all([
      this.db.checkConnectivity(),
      this.rateLimiter.checkConnectivity(),
    ]);
    return {
      status: postgres && redis ? 'ok' : 'degraded',
      service: 'secureauth-backend',
      dependencies: { postgres, redis },
      timestamp: new Date().toISOString(),
    };
  }
}
