import { HttpException, Injectable, InternalServerErrorException } from '@nestjs/common'
import { JwtService } from '@nestjs/jwt'
import { Prisma } from '@prisma/client'
import type { Response } from 'express'
import { PayloadInterface } from '../interfaces/interfaces'
import { PrismaService } from '../prisma/prisma.service'
import { RedisService } from '../redis/redis.service'

@Injectable()
export class LogoutService {
    constructor(
        private prisma: PrismaService,
        private jwt: JwtService,
        private redis: RedisService,
    ) {}

    async logoutUserService(access_token: string, response: Response) {
        try {
            response.clearCookie('access_token', { httpOnly: true, secure: true })
            if (access_token) {
                let payload: PayloadInterface | null = null
                try {
                    payload = await this.jwt.verifyAsync<PayloadInterface>(access_token)
                } catch {}
                if (payload?.exp) {
                    const nowInSeconds = Math.floor(Date.now() / 1000)
                    if (payload.exp > nowInSeconds) {
                        await this.prisma.blacklisted_tokens.create({
                            data: {
                                token: access_token,
                                expires_at: new Date(payload.exp * 1000)
                            }
                        })
                        await this.redis.blacklist(access_token, payload.exp)
                    }
                }
            }
            return response.status(200).json({ message: 'Logged out successfully' })
        } catch(error) {
            console.log('[LOGOUT USER ERROR]: ', error)
            if (error instanceof HttpException)
                throw error
            if (error instanceof Prisma.PrismaClientKnownRequestError && error.code == 'P2002')
                return response.status(200).json({ message: 'Logged out successfully' })
            throw new InternalServerErrorException('Something went wrong, try again later')
        }
    }
}
