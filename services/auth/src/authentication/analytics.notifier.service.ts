import { Injectable } from '@nestjs/common'

@Injectable()
export class AnalyticsNotifierService {
    async notify() {
        try {
            await fetch(`${process.env.ADMIN_CONTAINER_URL}/admin/analytics`, {
                method: 'POST',
                headers: { 'send-analytics-key': `${process.env.SEND_ANALYTICS_KEY}` }
            })
        } catch(error) {
            console.log('[NOTIFY ANALITYCS ERROR]', error)
        }
    }
}
