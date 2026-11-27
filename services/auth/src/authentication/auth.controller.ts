import { Controller, Res, Get, Post, Patch, Body, UseGuards, Query } from '@nestjs/common'
import type { Response } from 'express'
import { registerDto } from '../dto/register.dto'
import { loginDto } from '../dto/login.dto'
import { forgotPasswordDto, resetPasswordDto } from '../dto/password.dto'
import { updateGoogleUserDto } from '../dto/google.dto'
import { code2faDto } from '../dto/2fa.dto'
import { RegisterService } from './auth.register.service'
import { LoginService } from './auth.login.service'
import { TwoFactorService } from './auth.2fa.service'
import { PasswordResetService } from './auth.password.service'
import { GoogleAuthService } from './auth.google.service'
import { LogoutService } from './auth.logout.service'
import { JWTGuard } from '../guards/jwt.guard'
import { OnboardingJWTGuard } from '../guards/onboarding-jwt.guard'
import { JWT2faGuard } from '../guards/2fa-jwt.guard'
import { AuthGuard } from '@nestjs/passport';
import { ThrottlerGuard } from '@nestjs/throttler'
import { UserDecorator } from '../decoratores/user.decorator';
import type { GooglePayloadInterface, OnboardingPayloadInterface, TwoFactorPayloadInterface } from '../interfaces/interfaces';
import { TokenDecorator } from '../decoratores/token.decorator';
import { GoogleGuard } from '../guards/google.guard'

@Controller('auth')
export class AuthController {
	constructor(
		private registerService: RegisterService,
		private loginService: LoginService,
		private twoFactorService: TwoFactorService,
		private passwordResetService: PasswordResetService,
		private googleAuthService: GoogleAuthService,
		private logoutService: LogoutService,
	) {}

	@Get('/verify-token')
	@UseGuards(JWTGuard)
	verifyToken() { return { message: 'token valid' } }

	@Post('/register')
	registerUser(@Body() dto:registerDto) {
		return this.registerService.registerUsersService(dto)
	}

	@Post('/login')
	@UseGuards(ThrottlerGuard)
	loginUser(@Body() dto: loginDto, @Res() response: Response){
		return this.loginService.loginUsersService(dto, response)
	}

	@Post('/login-admin')
	@UseGuards(ThrottlerGuard)
    loginAdmin(@Body() dto: loginDto, @Res() response: Response) {
        return this.loginService.loginAdminService(dto, response)
    }

	@Get('/verify-2fa-token')
	@UseGuards(JWT2faGuard)
	verify2faToken() {
		return { message: 'token valid' }
	}

	@Get('/verify-2fa-code')
    @UseGuards(ThrottlerGuard)
	@UseGuards(JWT2faGuard)
	verify2faCode(@Query() dto: code2faDto, @UserDecorator() request_user: TwoFactorPayloadInterface, @TokenDecorator('token_2fa') token_2fa: string, @Res() response: Response) {
		return this.twoFactorService.verify2faCodeService(dto, request_user, token_2fa, response)
	}
	
	@Post('/forgot-password')
	@UseGuards(ThrottlerGuard)
	forgetPassword(@Body() dto:forgotPasswordDto) {
		return this.passwordResetService.forgetPasswordService(dto)
	}

	@Get('/verify-reset-password-token')
	resetPasswordToken(@Query('token') token: string) {
		return this.passwordResetService.resetPasswordTokenService(token)
	}

	@Patch('/reset-password')
	resetPassword(@Body() dto:resetPasswordDto) {
		return this.passwordResetService.resetPasswordService(dto)
	}

	@Get('/google')
	@UseGuards(AuthGuard('google'))
	googleAuth() {}

	@Get('/google/callback')
	@UseGuards(GoogleGuard)
	googleAuthCallback(@UserDecorator() google_user: GooglePayloadInterface, @Res() response: Response) {
		return this.googleAuthService.googleAuthCallbackService(google_user, response)
	}

	@Get('/verify-onboarding-token')
	@UseGuards(OnboardingJWTGuard)
	verifyOnboardingToken(@UserDecorator() request_user: OnboardingPayloadInterface) {
		return { message: 'token valid', request_user }
	}

	@Patch('/onboarding')
	@UseGuards(OnboardingJWTGuard)
	updateGoogleUser(@Body() dto: updateGoogleUserDto, @UserDecorator() request_user: OnboardingPayloadInterface, @TokenDecorator('onboarding_token') onboarding_token: string, @Res() response: Response) {
		return this.googleAuthService.updateGoogleUserService(dto, request_user, onboarding_token, response)
	}

	@Get('/logout')
	logoutUser(@TokenDecorator('access_token') access_token: string, @Res() response: Response) {
		return this.logoutService.logoutUserService(access_token, response)
	}
}
