import { Injectable, OnModuleInit } from '@nestjs/common'
import { ConfigService } from '@nestjs/config'
import * as bcrypt from 'bcrypt'
import { PrismaService } from '../prisma/prisma.service'

@Injectable()
export class SuperadminSeedService implements OnModuleInit {
    constructor(
        private prisma: PrismaService,
        private config: ConfigService,
    ) {}

    async onModuleInit() {
        try {
            const email = this.config.get<string>('SUPERADMIN_EMAIL')
            const first_name = this.config.get<string>('SUPERADMIN_FIRST_NAME')
            const last_name = this.config.get<string>('SUPERADMIN_LAST_NAME')
            const phone_number = this.config.get<string>('SUPERADMIN_PHONE_NUMBER')
            const region = this.config.get<string>('SUPERADMIN_REGION')
            const city = this.config.get<string>('SUPERADMIN_CITY')
            const password = this.config.get<string>('SUPERADMIN_PASSWORD')
            if (!email || !first_name || !last_name || !phone_number || !region || !city || !password) {
                console.log('[CREDENTIALS NOT FOUND]')
                return
            }
            const exists = await this.prisma.users.findUnique({ where: { email } })
            if (exists)
                return
            await this.prisma.users.create({
                data: {
                    email,
                    password: await bcrypt.hash(password, 10),
                    first_name,
                    last_name,
                    phone: phone_number,
                    region,
                    city,
                    role: 'superadmin',
                    enable_2fa: true
                },
            })
        } catch(error) {
            console.log("[CREATING SUPERADMIN ERROR]:", error)
        }
    }
}
