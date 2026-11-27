import { ForbiddenException, HttpException, Injectable, InternalServerErrorException, UnauthorizedException } from '@nestjs/common'
import { JwtService } from '@nestjs/jwt'
import { users } from '@prisma/client'
import * as bcrypt from 'bcrypt'
import * as crypto from 'crypto'
import type { Response } from 'express'
import { loginDto } from '../dto/login.dto'
import { MailService } from '../mail/mail.service'
import { PrismaService } from '../prisma/prisma.service'

@Injectable()
export class LoginService {
    constructor(
        private prisma: PrismaService,
        private jwt: JwtService,
        private mailer: MailService,
    ) {}

    async loginUsersService(dto: loginDto, response: Response) {
        try {
            dto.email = dto.email.trim()
            let user: users | null = await this.prisma.users.findUnique({ where: {email: dto.email} })
            if (!user || !user.password)
                throw new UnauthorizedException('Email or password incorrect')
            const password_check: boolean = await bcrypt.compare(dto.password, user.password)
            if (!password_check)
                throw new UnauthorizedException('Email or password incorrect')
            if (user.delete_at && user.deleted_by_admin)
                throw new UnauthorizedException('Email or password incorrect')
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
                return response.status(200).json({ message: '2fa code sent successfully', enable_2fa: true })
            }
            const payload = {
                user_id : user.user_id,
                role: user.role,
                purpose: 'access',
            }
            const token : string = await this.jwt.signAsync(payload, { expiresIn: '1d' })
            response.cookie('access_token', token, {
                maxAge: 24 * 60 * 60 * 1000,
                httpOnly: true,
                secure: true
            })
            return response.status(200).json({ message: 'User logged in successfully', enable_2fa: false })
        } catch(error) {
            console.log('[LOGIN USER ERROR]: ', error)
            if (error instanceof HttpException)
                throw error
            throw new InternalServerErrorException('Something went wrong, try again later')
        }
    }

    async loginAdminService(dto: loginDto, response: Response) {
        try {
            dto.email = dto.email.trim()
            const user: users | null = await this.prisma.users.findUnique({ where: { email: dto.email } })
            if (!user || !user.password)
                throw new UnauthorizedException('Email or password incorrect')
            const passwordCheck: boolean = await bcrypt.compare(dto.password, user.password)
            if (!passwordCheck)
                throw new UnauthorizedException('Email or password incorrect')
            if (user.delete_at && user.deleted_by_admin)
                throw new UnauthorizedException('Email or password incorrect')
            if (user.delete_at && !user.deleted_by_admin)
                await this.prisma.users.update({ where: { user_id: user.user_id }, data: { delete_at: null } })
            if (user.role !== 'admin' && user.role !== 'superadmin')
                throw new ForbiddenException('You don\'t have access to this page')
            const code: number = crypto.randomInt(100000, 999999)
            const updatedUser: users | null = await this.prisma.users.update({
                where: { user_id: user.user_id },
                data: { code_2fa: code.toString() }
            })
            if (!updatedUser || !updatedUser.code_2fa)
                throw Error
            await this.mailer.send2faCodeEmail(updatedUser.email, updatedUser.code_2fa)
            const payload = {
                user_id: user.user_id,
                purpose: '2fa'
            }
            const token = await this.jwt.signAsync(payload, { expiresIn: '5m' })
            response.cookie('token_2fa', token, {
                maxAge: 5 * 60 * 1000,
                httpOnly: true,
                secure: true
            })
            return response.status(200).json('Logged in successfully')
        } catch(error) {
            console.log('[LOGIN ADMIN ERROR]', error)
            if (error instanceof HttpException)
                throw error
            throw new InternalServerErrorException('Something went wrong, try again later')
        }
    }
}
