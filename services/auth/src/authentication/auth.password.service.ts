import { BadRequestException, HttpException, Injectable, InternalServerErrorException, UnauthorizedException } from '@nestjs/common'
import { users } from '@prisma/client'
import * as bcrypt from 'bcrypt'
import { randomBytes } from 'crypto'
import { forgotPasswordDto, resetPasswordDto } from '../dto/password.dto'
import { MailService } from '../mail/mail.service'
import { PrismaService } from '../prisma/prisma.service'

@Injectable()
export class PasswordResetService {
    constructor(
        private prisma: PrismaService,
        private mailer: MailService,
    ) {}

    async forgetPasswordService(dto: forgotPasswordDto) {
        try {
            dto.email = dto.email.trim()
            const user: users | null = await this.prisma.users.findUnique({ where: {email: dto.email} })
            if (!user)
                return { message: 'Verify link was sent to your email successfully' }
            const token: string = randomBytes(32).toString('hex')
            const expire_time = new Date(Date.now() + 10 * 60 * 1000)
            await this.prisma.users.update({
                where: { email: user.email },
                data: { reset_token: token, reset_token_expire_time: expire_time }
            })
            await this.mailer.send_reset_email(user.email, token)
            return { message: 'Verify link was sent to your email successfully' }
        } catch(error) {
            console.log('[FORGOT PASSWORD ERROR]: ', error)
            throw new InternalServerErrorException('Something went wrong, try again later')
        }
    }

    async resetPasswordTokenService(token: string) {
        if (!token)
            throw new UnauthorizedException('Invalid or expired session')
        const user: users | null = await this.prisma.users.findUnique({ where: {reset_token: token} })
        if (!user || !user.reset_token_expire_time || user.reset_token_expire_time < new Date())
            throw new UnauthorizedException('Invalid or expired session')
    }

    async resetPasswordService(dto: resetPasswordDto) {
        try {
            if (!dto.token)
                throw new UnauthorizedException('Invalid or expired session')
            const user: users | null = await this.prisma.users.findUnique({ where: {reset_token: dto.token} })
            if (!user || !user.reset_token_expire_time || user.reset_token_expire_time < new Date())
                throw new UnauthorizedException('Invalid or expired session')
            if (user.password) {
                const password_match = await bcrypt.compare(dto.password, user.password)
                if (password_match)
                    throw new BadRequestException('New password matches the old one')
            }
            const encrypted_password: string = await bcrypt.hash(dto.password, 10)
            await this.prisma.users.update({
                where: {user_id: user.user_id},
                data: {
                    password: encrypted_password,
                    reset_token: null,
                    reset_token_expire_time: null
                }
            })
            return { message: 'Password changed successfully' }
        } catch(error) {
            if (error instanceof HttpException)
                throw error
            throw new InternalServerErrorException('Something went wrong, try again later')
        }
    }
}
