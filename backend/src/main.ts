import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import { FastifyAdapter, NestFastifyApplication } from '@nestjs/platform-fastify';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import { AppModule } from './app.module';
import { APP_CONFIG, AppConfig } from './common/config';
import { RedactingLogger } from './common/redacting-logger';

async function bootstrap(): Promise<void> {
  const logger = new RedactingLogger('Bootstrap');
  const app = await NestFactory.create<NestFastifyApplication>(
    AppModule,
    new FastifyAdapter({
      bodyLimit: 11 * 1024 * 1024, // 11 MiB to allow 10 MiB padded E2EE backup envelope
      trustProxy: true,
    }),
    { logger: false },
  );

  const config = app.get<AppConfig>(APP_CONFIG);

  if (config.corsOrigins.length > 0) {
    app.enableCors({
      origin: config.corsOrigins,
      methods: ['GET', 'POST', 'PUT', 'DELETE'],
      allowedHeaders: ['Authorization', 'Content-Type', 'If-Match'],
      exposedHeaders: ['ETag'],
    });
  }

  // Baseline HTTP security headers (supplementing Nginx TLS 1.3 edge)
  const fastify = app.getHttpAdapter().getInstance();
  fastify.addHook('onSend', async (_request, reply, payload) => {
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('Referrer-Policy', 'no-referrer');
    reply.header('Cache-Control', 'no-store');
    return payload;
  });

  const openApiConfig = new DocumentBuilder()
    .setTitle('SecureAuth Platform API')
    .setDescription(
      'Optional Push Authentication (RLS multi-tenant) & Isolated Zero-Knowledge E2EE Cloud Backup API. Ordinary third-party TOTP/HOTP secrets MUST NEVER be transmitted to this service.',
    )
    .setVersion('0.1.0')
    .addBearerAuth()
    .build();

  const document = SwaggerModule.createDocument(app, openApiConfig);
  SwaggerModule.setup('api/docs', app, document);

  await app.listen(config.port, config.host);
  logger.info('SecureAuth backend started', {
    env: config.nodeEnv,
    host: config.host,
    port: config.port,
    openApi: '/api/docs',
  });
}

void bootstrap();
