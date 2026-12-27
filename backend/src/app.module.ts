import { Module } from '@nestjs/common';
import { APP_CONFIG, loadConfig } from './common/config';
import { DbService } from './database/db.service';
import { AuditService } from './modules/audit/audit.service';
import { BackupController, BackupService } from './modules/backup/backup.controller';
import { DevicesController, DevicesService } from './modules/devices/devices.controller';
import { MonitoringController } from './modules/monitoring/monitoring.controller';
import { RateLimiterService } from './modules/monitoring/rate-limiter.service';
import { TenantsController, TenantsService } from './modules/tenants/tenants.controller';

@Module({
  controllers: [
    MonitoringController,
    TenantsController,
    DevicesController,
    BackupController,
  ],
  providers: [
    { provide: APP_CONFIG, useFactory: loadConfig },
    DbService,
    RateLimiterService,
    AuditService,
    TenantsService,
    DevicesService,
    BackupService,
  ],
})
export class AppModule {}
