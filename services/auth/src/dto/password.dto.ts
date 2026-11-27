import { IsString, IsEmail, IsNotEmpty, MinLength, Matches } from 'class-validator'

export class forgotPasswordDto {
    @IsEmail({}, { message: 'Email is invalid' })
    @IsNotEmpty({ message: 'Email is required' })
    email!: string
}

export class resetPasswordDto {
    @Matches(/(?=.*[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?~`])/, { message: 'Password must contain at least 1 special character' })
    @Matches(/(?=.*\d)/, { message: 'Password must contain at least 1 number' })
    @Matches(/(?=.*[A-Z])/, { message: 'Password must contain at least 1 uppercase letter' })
    @Matches(/(?=.*[a-z])/, { message: 'Password must contain at least 1 lowercase letter' })
    @MinLength(8, { message: 'Password must be at least 8 characters long' })
    @IsString({ message: 'Password must be a string' })
    @IsNotEmpty({ message: 'Password is required' })
    password!: string

    token!: string
}
