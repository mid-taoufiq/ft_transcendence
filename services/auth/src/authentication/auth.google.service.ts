import { BadRequestException, HttpException, Injectable, InternalServerErrorException } from '@nestjs/common'
import { JwtService } from '@nestjs/jwt'
import { Prisma, temporary_users, users } from '@prisma/client'
import * as crypto from 'crypto'
import type { Response } from 'express'
import { updateGoogleUserDto } from '../dto/google.dto'
import { GooglePayloadInterface, OnboardingPayloadInterface } from '../interfaces/interfaces'
import { MailService } from '../mail/mail.service'
import { PrismaService } from '../prisma/prisma.service'
import { RedisService } from '../redis/redis.service'
import { moroccoRegions } from '../tools/regions'
import { AnalyticsNotifierService } from './analytics.notifier.service'

@Injectable()
export class GoogleAuthService {
    constructor(
        private prisma: PrismaService,
        private jwt: JwtService,
        private mailer: MailService,
        private redis: RedisService,
        private analyticsNotifier: AnalyticsNotifierService,
    ) {}

    async googleAuthCallbackService(google_user: GooglePayloadInterface, response: Response) {
        try {
            if (!google_user || !google_user.email)
                throw new InternalServerErrorException('Something went wrong, try again later')
            const user: users | null = await this.prisma.users.findUnique({ where: { email: google_user.email } })
            if (!user) {
                try {
                    const temporary_user: temporary_users = await this.prisma.temporary_users.create({
                        data: {
                            email: google_user.email,
                            first_name: google_user.first_name,
                            last_name: google_user.last_name ? google_user.last_name : null
                        }
                    })
                    const onboarding_payload = {
                        temporary_user_id : temporary_user.user_id,
                        purpose: 'onboarding',
                        has_last_name: google_user.last_name ? true : false
                    }
                    const onboarding_token: string = await this.jwt.signAsync(onboarding_payload, { expiresIn: '10m' })
                    response.cookie('onboarding_token', onboarding_token, {
                        maxAge: 10 * 60 * 1000,
                        httpOnly: true,
                        secure: true
                    })
                    return response.redirect(`${process.env.NEXT_PUBLIC_AUTH_FRONTEND_URL}/onboarding`)
                } catch (error) {
                    console.log('[TEMPORARY USERS ERROR]: ', error)
                    if (error instanceof Prisma.PrismaClientKnownRequestError && error.code == 'P2002') {
                        const temporary_user: temporary_users | null = await this.prisma.temporary_users.findUnique({ where: { email: google_user.email } })
                        if (!temporary_user)
                            throw new InternalServerErrorException('Something went wrong, try again later')
                        const onboarding_payload = {
                            temporary_user_id : temporary_user.user_id,
                            purpose: 'onboarding',
                            has_last_name: google_user.last_name ? true : false
                        }
                        const onboarding_token: string = await this.jwt.signAsync(onboarding_payload, { expiresIn: '10m' })
                        response.cookie('onboarding_token', onboarding_token, {
                            maxAge: 10 * 60 * 1000,
                            httpOnly: true,
                            secure: true
                        })
                        return response.redirect(`${process.env.NEXT_PUBLIC_AUTH_FRONTEND_URL}/onboarding`)
                    }
                    throw new InternalServerErrorException('Something went wrong, try again later')
                }
            }
            if (user.delete_at && user.deleted_by_admin)
                return response.redirect(`${process.env.NEXT_PUBLIC_AUTH_FRONTEND_URL}?error=You%20can't%20login`)
            else if (user.delete_at && !user.deleted_by_admin)
                await this.prisma.users.update({ where: { user_id: user.user_id }, data: { delete_at: null } })
            if (user.enable_2fa) {
                const code: number = crypto.randomInt(100000, 999999)
                const updated_user: users | null = await this.prisma.users.update({
                    where: { user_id: user.user_id },
                    data: { code_2fa: code.toString() }
                })
                if (!updated_user || !updated_user.code_2fa)
                    throw Error
                await this.mailer.send2faCodeEmail(updated_user.email, updated_user.code_2fa)
                const payload = {
                    user_id: user.user_id,
                    purpose: '2fa'
                }
                const token: string = await this.jwt.signAsync(payload, { expiresIn: '5m' })
                response.cookie('token_2fa', token, {
                    maxAge: 5 * 60 * 1000,
                    httpOnly: true,
                    secure: true
                })
                return response.redirect(`${process.env.NEXT_PUBLIC_AUTH_FRONTEND_URL}/login/2fa`)
            }
            const payload = {
                user_id : user.user_id,
                purpose: 'access',
                role: user.role
            }
            const access_token: string = await this.jwt.signAsync(payload, { expiresIn: '1d' })
            response.cookie('access_token', access_token, {
                maxAge: 24 * 60 * 60 * 1000,
                httpOnly: true,
                secure: true
            })
            return response.redirect(`${process.env.NEXT_PUBLIC_AUTH_FRONTEND_URL}`)
        } catch(error) {
            console.log('[REGISTER GOOGLE USER ERROR]: ', error)
            return response.redirect(`${process.env.NEXT_PUBLIC_AUTH_FRONTEND_URL}?error=Something%20went%20wrong,%20try%20again%20later`)
        }
    }

    async updateGoogleUserService(dto: updateGoogleUserDto, request_user: OnboardingPayloadInterface, onboarding_token: string, response: Response) {
        try {
            dto.phone_number = dto.phone_number.trim()
            const temporary_user: temporary_users | null = await this.prisma.temporary_users.findUnique({ where: { user_id: request_user.temporary_user_id } })
            if (!temporary_user)
                throw new InternalServerErrorException('Something went wrong, try again later')
            if (!temporary_user.last_name && !dto.last_name)
                throw new BadRequestException("Last name required")
            if (!temporary_user.last_name)
                dto.last_name = dto.last_name!.trim()
            dto.phone_number = dto.phone_number.trim()
            const cities = moroccoRegions.get(dto.region)
            if (!cities)
                throw new BadRequestException('Invalid region')
            if (!cities.includes(dto.city))
                throw new BadRequestException('Invalid city')
            const user = await this.prisma.users.create({
                data: {
                    first_name: temporary_user.first_name,
                    last_name: temporary_user.last_name ? temporary_user.last_name : dto.last_name!,
                    email: temporary_user.email,
                    region: dto.region,
                    city: dto.city,
                    phone: dto.phone_number,
                    role: dto.role
                }
            })
            await this.analyticsNotifier.notify()
            await this.prisma.temporary_users.delete({ where: { user_id: temporary_user.user_id } })
            await this.prisma.blacklisted_tokens.create({
                data: {
                    token: onboarding_token,
                    expires_at: new Date(request_user.exp * 1000)
                }
            })
            await this.redis.blacklist(onboarding_token, request_user.exp)
            response.clearCookie('onboarding_token', { httpOnly: true, secure: true })
            const new_payload = {
                user_id : user.user_id,
                purpose: 'access',
                role: user.role
            }
            const access_token: string = await this.jwt.signAsync(new_payload, { expiresIn: '1d' })
            response.cookie('access_token', access_token, {
                maxAge: 24 * 60 * 60 * 1000,
                httpOnly: true,
                secure: true
            })
            return response.status(200).json({ message: 'Data updated successfully' })
        } catch(error) {
            console.log('[UPDATE GOOGLE USER ERROR]: ', error)
            if (error instanceof HttpException)
                throw error
            throw new InternalServerErrorException('Something went wrong, try again later')
        }
    }
}
