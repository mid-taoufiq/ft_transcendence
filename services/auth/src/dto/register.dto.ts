import { IsString, IsEmail, IsNotEmpty, MinLength, MaxLength, Matches, IsIn } from 'class-validator'
import { role } from '@prisma/client'

export class registerDto {
    @Matches(/^\p{L}+(?:[ -]\p{L}+)*$/u, { message: 'First name must contain only letters and spaces' })
    @MaxLength(20, { message: 'First name must not exceed 20 characters' })
    @IsString({ message: 'First name must be a string' })
    @IsNotEmpty({ message: 'First name is required' })
    first_name!: string

    @Matches(/^\p{L}+(?:[ -]\p{L}+)*$/u, { message: 'Last name must contain only letters and spaces' })
    @MaxLength(20, { message: 'Last name must not exceed 20 characters' })
    @IsString({ message: 'Last name must be a string' })
    @IsNotEmpty({ message: 'Last name is required' })
    last_name!: string

    @IsEmail({}, { message: 'Email is invalid' })
    @IsNotEmpty({ message: 'Email is required' })
    email!: string

    @Matches(/^[0-9]+$/, { message: 'Phone number must contain digits only' })
    @MinLength(10, { message: 'Phone number must be at least 10 digits long' })
    @MaxLength(10, { message: 'Phone number must not exceed 10 digits' })
    @IsString({ message: 'Phone number must be a string' })
    @IsNotEmpty({ message: 'Phone number is required' })
    phone_number!: string

    @IsIn(['client', 'pharmacy'], { message: 'Role must be client or pharmacy only' })
    @IsNotEmpty({ message: 'Role is required' })
    role!: role

    @IsString({ message: 'Region must be a string' })
    @IsNotEmpty({ message: 'Region is required' })
    region!: string

    @IsString({ message: 'City must be a string' })
    @IsNotEmpty({ message: 'City is required' })
    city!: string

    @Matches(/(?=.*[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?~`])/, { message: 'Password must contain at least 1 special character' })
    @Matches(/(?=.*\d)/, { message: 'Password must contain at least 1 number' })
    @Matches(/(?=.*[A-Z])/, { message: 'Password must contain at least 1 uppercase letter' })
    @Matches(/(?=.*[a-z])/, { message: 'Password must contain at least 1 lowercase letter' })
    @MinLength(8, { message: 'Password must be at least 8 characters long' })
    @IsString({ message: 'Password must be a string' })
    @IsNotEmpty({ message: 'Password is required' })
    password!: string
}
