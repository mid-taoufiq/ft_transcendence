import { IsString, IsNotEmpty } from 'class-validator'

export class code2faDto {
    @IsString({ message: 'Code must be a string' })
    @IsNotEmpty({ message: 'Code is required' })
    code!: string
}
