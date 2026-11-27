import { BadRequestException, ConflictException, HttpException, Injectable, InternalServerErrorException } from '@nestjs/common'
import { Prisma, users } from '@prisma/client'
import * as bcrypt from 'bcrypt'
import { registerDto } from '../dto/register.dto'
import { PrismaService } from '../prisma/prisma.service'
import { moroccoRegions } from '../tools/regions'
import { AnalyticsNotifierService } from './analytics.notifier.service'

@Injectable()
export class RegisterService {
    constructor(
        private prisma: PrismaService,
        private analyticsNotifier: AnalyticsNotifierService,
    ) {}

    async registerUsersService(dto: registerDto) {
        try {
            dto.first_name = dto.first_name.trim()
            dto.last_name = dto.last_name.trim()
            dto.email = dto.email.trim()
            dto.phone_number = dto.phone_number.trim()
            const cities = moroccoRegions.get(dto.region)
            if (!cities)
                throw new BadRequestException('Invalid region')
            if (!cities.includes(dto.city))
                throw new BadRequestException('Invalid city')
            const hashed_password: string = await bcrypt.hash(dto.password, 10)
            const user: users = await this.prisma.users.create({ data: {
                first_name: dto.first_name,
                last_name: dto.last_name,
                email: dto.email,
                phone: dto.phone_number,
                region: dto.region,
                city: dto.city,
                role: dto.role,
                password: hashed_password
            } })
            await this.analyticsNotifier.notify()
            return { user_id: user.user_id , message: 'User created successfully' }
        } catch(error) {
            console.log('[REGISTER USER ERROR]: ', error)
            if (error instanceof HttpException)
                throw error
            if (error instanceof Prisma.PrismaClientKnownRequestError && error.code == 'P2002')
                throw new ConflictException('Email already in use')
            throw new InternalServerErrorException('Something went wrong, try again later')
        }
    }
}
