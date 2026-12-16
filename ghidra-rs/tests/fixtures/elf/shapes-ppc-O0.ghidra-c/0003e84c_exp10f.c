
/* WARNING: Unknown calling convention */

f32 exp10f(f32 x)

{
  uint uVar1;
  float fVar2;
  f32 x_00;
  undefined *puVar3;
  undefined4 in_f1;
  double dVar4;
  double dVar5;
  double dVar6;
  
  dVar4 = (double)CONCAT44(x,in_f1);
                    /* Unresolved local var: math.modf.Modf(f32) r1@[???]
                       Unresolved local var: f32 yi@[???]
                       Unresolved local var: f32 yf@[???]
                       Unresolved local var: f32 a1@[???]
                       Unresolved local var: i32 ae@[???]
                       Unresolved local var: math.frexp.Frexp(f32) r2@[???]
                       Unresolved local var: i32 xe@[???]
                       Unresolved local var: f32 x1@[???]
                       Unresolved local var: i32 i@[???] */
  if (dVar4 == 0.0) {
    puVar3 = (undefined *)0x10000;
  }
  else if (NAN(dVar4)) {
    puVar3 = (undefined *)0x10000;
  }
  else if (dVar4 == 1.0) {
    puVar3 = (undefined *)0x10000;
  }
  else {
                    /* Unresolved local var: u32 remove_sign@[???] */
    if (ABS((float)dVar4) == INFINITY) {
      puVar3 = &DAT_00010ef0;
    }
    else if (dVar4 == 0.5) {
      puVar3 = (undefined *)0x10000;
    }
    else if (dVar4 == -0.5) {
      puVar3 = (undefined *)0x10000;
    }
    else {
      dVar5 = ABS(dVar4);
      dVar6 = dVar5;
                    /* Unresolved local var: f32 ipart@[???] */
      truncf((f32)((ulonglong)dVar5 >> 0x20));
      if (2147483648.0 <= dVar5) {
        puVar3 = (undefined *)
                 expf((f32)((ulonglong)(double)(float)(dVar4 * 2.3025851249694824) >> 0x20));
      }
      else {
        fVar2 = (float)(dVar6 - dVar5);
        if (fVar2 != 0.0) {
          if (0.5 < fVar2) {
            fVar2 = fVar2 + -1.0;
            dVar5 = (double)(float)(dVar5 + 1.0);
          }
          expf((f32)((ulonglong)(double)(fVar2 * 2.3025851) >> 0x20));
        }
        uVar1 = (uint)dVar5;
        if (uVar1 == 0) {
          x_00 = 0.0;
        }
        else {
          x_00 = (f32)((uVar1 & 1) * 4);
          if (((((uVar1 != 1) &&
                (x_00 = (f32)(((int)(uVar1 << 0x1e | uVar1 >> 2) >> 0x1f & 7U) + (int)x_00),
                3 < uVar1)) &&
               (x_00 = (f32)((int)x_00 + ((int)(uVar1 << 0x1d | uVar1 >> 3) >> 0x1f & 0xeU)),
               7 < uVar1)) &&
              ((x_00 = (f32)((int)x_00 + ((int)(uVar1 << 0x1c | uVar1 >> 4) >> 0x1f & 0x1bU)),
               0xf < uVar1 &&
               (x_00 = (f32)((int)x_00 + ((int)(uVar1 << 0x1b | uVar1 >> 5) >> 0x1f & 0x36U)),
               0x1f < uVar1)))) &&
             ((x_00 = (f32)((int)x_00 + ((int)(uVar1 << 0x1a | uVar1 >> 6) >> 0x1f & 0x6bU)),
              0x3f < uVar1 &&
              ((x_00 = (f32)((int)x_00 + ((int)(uVar1 << 0x19 | uVar1 >> 7) >> 0x1f & 0xd5U)),
               0x7f < uVar1 &&
               (x_00 = (f32)((int)x_00 + ((int)(uVar1 << 0x18 | uVar1 >> 8) >> 0x1f & 0x1aaU)),
               0xff < uVar1)))))) {
            x_00 = (f32)((int)x_00 + 0x353);
          }
        }
        if (dVar4 < 0.0) {
          x_00 = (f32)-(int)x_00;
        }
        puVar3 = (undefined *)ldexp__func_144(x_00,0x10000);
      }
    }
  }
  return (f32)puVar3;
}

