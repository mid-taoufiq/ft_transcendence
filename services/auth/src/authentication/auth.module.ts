import { Module } from '@nestjs/common'
import { JwtModule } from '@nestjs/jwt'
import { AuthController } from './auth.controller';
import { RegisterService } from './auth.register.service';
import { LoginService } from './auth.login.service';
import { TwoFactorService } from './auth.2fa.service';
import { PasswordResetService } from './auth.password.service';
import { GoogleAuthService } from './auth.google.service';
import { LogoutService } from './auth.logout.service';
import { AnalyticsNotifierService } from './analytics.notifier.service';
import { SuperadminSeedService } from './superadmin.seed.service';
import { readFileSync } from 'fs'
import { PrismaService } from '../prisma/prisma.service';
import { MailService } from '../mail/mail.service';
import { RedisService } from '../redis/redis.service'
import { GoogleStrategy } from '../strategy/google.strategy'
import { ThrottlerModule } from '@nestjs/throttler';
import { ConfigService } from '@nestjs/config';

@Module({
	imports: [
		ThrottlerModule.forRoot({
			throttlers: [{ ttl: 60000, limit: 10 }],
			errorMessage: 'too many attempts, try again in 1 minute'
		}),
		JwtModule.register({
			privateKey: readFileSync('/usr/keys/private-key.pem', 'utf-8'),
			publicKey: readFileSync('/usr/keys/public-key.pem', 'utf-8'),
			signOptions: {algorithm: 'RS256', expiresIn: '1d'}
		})
	],
	controllers: [AuthController],
	providers: [
		RegisterService,
		LoginService,
		TwoFactorService,
		PasswordResetService,
		GoogleAuthService,
		LogoutService,
		AnalyticsNotifierService,
		SuperadminSeedService,
		PrismaService,
		MailService,
		GoogleStrategy,
		RedisService,
		ConfigService,
	]
})
export class AuthModule {}
