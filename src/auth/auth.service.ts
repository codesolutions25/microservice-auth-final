import { HttpException, HttpStatus, Injectable, Logger, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { PrismaService } from '../prisma/prisma.service';
import * as bcrypt from 'bcrypt';

export interface JwtPayload {
  sub: number;
  username: string;
}

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);
  private readonly SALT_ROUNDS = 10;

  constructor(
    private jwtService: JwtService,
    private prisma: PrismaService,
  ) {}

  async validateUser(username: string, password: string): Promise<any> {
    try {
      this.logger.log(`Validando usuario: ${username}`);
      
      const user = await this.prisma.usuario.findUnique({
        where: { username },
        include: { persona: true }
      });

      if (!user) {
        this.logger.warn(`Usuario no encontrado: ${username}`);
        return null;
      }

      // Comparación directa de contraseñas sin encriptación
      if (password !== user.password) {
        this.logger.warn(`Contraseña incorrecta para el usuario: ${username}`);
        return null;
      }

      const { password: _, ...result } = user;
      return result;
      
    } catch (error) {
      this.logger.error('Error al validar usuario:', error);
      throw new UnauthorizedException('Error en la autenticación');
    }
  }

  async login(user: any) {
    const payload: JwtPayload = { 
      username: user.username, 
      sub: user.id 
    };

    return {
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        persona: user.persona
      },
      access_token: this.jwtService.sign(payload, {
        expiresIn: '1d',
      }),
    };
  }

  async getProfile(userId: number) {
    try {
      const user = await this.prisma.usuario.findUnique({
        where: { id: userId },
        include: { persona: true }
      });

      if (!user) {
        throw new HttpException('Usuario no encontrado', HttpStatus.NOT_FOUND);
      }

      const { password, ...result } = user;
      return result;
      
    } catch (error) {
      this.logger.error('Error al obtener perfil:', error);
      throw new HttpException(
        'Error al obtener el perfil del usuario',
        HttpStatus.INTERNAL_SERVER_ERROR
      );
    }
  }
}
