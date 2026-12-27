import { Module } from '@nestjs/common';
import { PlatformAdminGuard, PushAuthGuard, RolesGuard } from './common/auth.guard';
import { APP_CONFIG, loadConfig } from './common/config';
import { DbService } from './database/db.service';
import { AuditController } from './modules/audit/audit.controller';
import { AuditService } from './modules/audit/audit.service';
import { AuthController, AuthService } from './modules/auth/auth.controller';
import { BackupController, BackupService } from './modules/backup/backup.controller';
import { BackupStorageService } from './modules/backup/storage-adapter';
import { ChallengesController, ChallengesService } from './modules/challenges/challenges.controller';
import { DevicesController, DevicesService } from './modules/devices/devices.controller';
import { MonitoringController } from './modules/monitoring/monitoring.controller';
import { RateLimitGuard } from './modules/monitoring/rate-limit.guard';
import { RateLimiterService } from './modules/monitoring/rate-limiter.service';
import { PushDispatcherService } from './modules/push/push-dispatcher.service';
import { WebhookService } from './modules/push/webhook.service';
import { TenantsController, TenantsService } from './modules/tenants/tenants.controller';

@Module({
  controllers: [
    MonitoringController,
    AuthController,
    TenantsController,
    DevicesController,
    ChallengesController,
    AuditController,
    BackupController,
  ],
  providers: [
    { provide: APP_CONFIG, useFactory: loadConfig },
    DbService,
    RateLimiterService,
    RateLimitGuard,
    PlatformAdminGuard,
    PushAuthGuard,
    RolesGuard,
    AuditService,
    AuthService,
    TenantsService,
    DevicesService,
    PushDispatcherService,
    WebhookService,
    ChallengesService,
    BackupStorageService,
    BackupService,
  ],
})
export class AppModule {}
