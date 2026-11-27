import { IsString, IsNotEmpty, MinLength, MaxLength, Matches, IsIn, IsOptional } from 'class-validator'
import { role } from '@prisma/client'

export class updateGoogleUserDto {
    @Matches(/^[0-9]+$/, { message: 'Phone number must contain digits only' })
    @MinLength(10, { message: 'Phone number must be at least 10 digits long' })
    @MaxLength(10, { message: 'Phone number must not exceed 10 digits' })
    @IsString({ message: 'Phone number must be a string' })
    @IsNotEmpty({ message: 'Phone number is required' })
    phone_number!: string

    @IsString({ message: 'Region must be a string' })
    @IsNotEmpty({ message: 'Region is required' })
    region!: string

    @IsString({ message: 'City must be a string' })
    @IsNotEmpty({ message: 'City is required' })
    city!: string

    @IsIn(['client', 'pharmacy'], { message: 'Role must be client or pharmacy only' })
    @IsNotEmpty({ message: 'Role is required' })
    role!: role

    @Matches(/^\p{L}+(?:[ -]\p{L}+)*$/u, { message: 'Last name must contain only letters and spaces' })
    @MaxLength(20, { message: 'Last name must not exceed 20 characters' })
    @IsString({ message: 'Last name must be a string' })
    @IsOptional()
    last_name?: string
}
