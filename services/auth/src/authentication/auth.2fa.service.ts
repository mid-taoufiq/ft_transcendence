import { BadRequestException, HttpException, Injectable, InternalServerErrorException, UnauthorizedException } from '@nestjs/common'
import { JwtService } from '@nestjs/jwt'
import { users } from '@prisma/client'
import type { Response } from 'express'
import { code2faDto } from '../dto/2fa.dto'
import { TwoFactorPayloadInterface } from '../interfaces/interfaces'
import { PrismaService } from '../prisma/prisma.service'
import { RedisService } from '../redis/redis.service'

@Injectable()
export class TwoFactorService {
    constructor(
        private prisma: PrismaService,
        private jwt: JwtService,
        private redis: RedisService,
    ) {}

    async verify2faCodeService(dto: code2faDto, request_user: TwoFactorPayloadInterface, token_2fa: string, response: Response) {
        try {
            const user: users | null = await this.prisma.users.findUnique({ where: { user_id: request_user.user_id } })
            if (!user)
                throw new UnauthorizedException('Invalid or expired session, try to login again')
            if (user.code_2fa !== dto.code)
                throw new BadRequestException('Verification code invalid')
            await this.prisma.blacklisted_tokens.create({
                data: {
                    token: token_2fa,
                    expires_at: new Date(request_user.exp * 1000)
                }
            })
            await this.redis.blacklist(token_2fa, request_user.exp)
            response.clearCookie('token_2fa', { httpOnly: true, secure: true })
            await this.prisma.users.update({
                where: { user_id: request_user.user_id },
                data: {code_2fa: null}
            })
            const new_payload = {
                user_id : user.user_id,
                role: user.role,
                purpose: 'access'
            }
            const token : string = await this.jwt.signAsync(new_payload, { expiresIn: '1d' })
            response.cookie('access_token', token, {
                maxAge: 24 * 60 * 60 * 1000,
                httpOnly: true,
                secure: true
            })
            return response.status(200).json({ message: 'User logged successfully' })
        } catch (error) {
            if (error instanceof HttpException)
                throw error
            throw new InternalServerErrorException('Something went wrong, try again later')
        }
    }
}
