
/* WARNING: Unknown calling convention */

f64 fmod_f64(f64 x,f64 y)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  bool bVar10;
  
  uVar3 = SUB84(y,0);
  uVar9 = (uint)((ulonglong)y >> 0x20);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 bits_minus_1@[???]
                       Unresolved local var: u64 uy@[???]
                       Unresolved local var: u64 ux@[???]
                       Unresolved local var: u64 i@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: i32 ex@[???] */
  uVar8 = (uint)((ulonglong)x >> 0x20);
  uVar1 = SUB84(x,0);
  uVar4 = (uint)((ulonglong)((longlong)y << 1) >> 0x20);
  uVar5 = (uVar9 & 0x7fffffff) >> 0x14;
  uVar2 = (uVar8 & 0x7fffffff) >> 0x14;
  if ((((longlong)y << 1 == 0) || (NAN((double)y))) || (uVar2 == 0x7ff)) {
    return (f64)(((double)x * (double)y) / ((double)x * (double)y));
  }
  uVar6 = (uint)((ulonglong)((longlong)x << 1) >> 0x20);
  if (uVar6 < uVar4 || uVar4 - uVar6 < (uint)((uint)((longlong)x << 1) <= uVar3 << 1)) {
    if (((uVar1 ^ uVar3) & 0x7fffffff) == 0 && uVar6 == uVar4) {
      x = (f64)((double)x * 0.0);
    }
    return x;
  }
  if (uVar2 == 0) {
    uVar4 = uVar8 << 0xc | uVar1 >> 0x14;
    if ((int)uVar4 < 0) {
      uVar2 = 0;
    }
    else {
      uVar6 = uVar1 << 0xc;
      uVar2 = 0;
      do {
        uVar2 = uVar2 - 1;
        uVar4 = uVar4 << 1 | uVar6 >> 0x1f;
        uVar6 = uVar6 << 1;
      } while (uVar4 < 0x80000000);
    }
    uVar6 = 1 - uVar2;
    uVar7 = -uVar2 - 0x1f;
    uVar4 = uVar1 >> (0x20 - uVar6 & 0xff) | uVar8 << (uVar6 & 0xff);
    if (-1 < (int)uVar7) {
      uVar4 = uVar1 << (uVar7 & 0xff);
    }
    uVar1 = uVar1 << (uVar6 & 0xff);
    if (-1 < (int)uVar7) {
      uVar1 = 0;
    }
    if (uVar5 != 0) goto LAB_0003f9c0;
LAB_0003fa70:
    uVar6 = uVar9 << 0xc | uVar3 >> 0x14;
    if ((int)uVar6 < 0) {
      uVar5 = 0;
    }
    else {
      uVar7 = uVar3 << 0xc;
      uVar5 = 0;
      do {
        uVar5 = uVar5 - 1;
        uVar6 = uVar6 << 1 | uVar7 >> 0x1f;
        uVar7 = uVar7 << 1;
      } while (uVar6 < 0x80000000);
    }
    uVar6 = 1 - uVar5;
    uVar9 = uVar3 >> (0x20 - uVar6 & 0xff) | uVar9 << (uVar6 & 0xff);
    uVar7 = -uVar5 - 0x1f;
    if (-1 < (int)uVar7) {
      uVar9 = uVar3 << (uVar7 & 0xff);
    }
    uVar3 = uVar3 << (uVar6 & 0xff);
    if (-1 < (int)uVar7) {
      uVar3 = 0;
    }
    uVar6 = uVar2;
    if ((int)uVar2 <= (int)uVar5) goto LAB_0003f9d0;
LAB_0003faec:
    do {
      uVar6 = uVar5;
      uVar7 = uVar4 - (uVar9 + (uVar1 < uVar3));
      uVar5 = uVar1;
      if ((-1 < (int)uVar7) &&
         (uVar5 = uVar1 - uVar3, uVar4 = uVar7, uVar1 - uVar3 == 0 && uVar7 == 0))
      goto LAB_0003fb78;
      uVar2 = uVar2 - 1;
      uVar4 = uVar4 << 1 | uVar5 >> 0x1f;
      uVar1 = uVar5 * 2;
      uVar5 = uVar6;
    } while ((int)uVar6 < (int)uVar2);
    uVar5 = uVar4 - (uVar9 + (uVar1 < uVar3));
    uVar3 = uVar1 - uVar3;
    if ((int)uVar5 < 0) goto LAB_0003fb34;
  }
  else {
    uVar4 = uVar8 & 0xfffff | 0x100000;
    if (uVar5 == 0) goto LAB_0003fa70;
LAB_0003f9c0:
    uVar9 = uVar9 & 0xfffff | 0x100000;
    uVar6 = uVar2;
    if ((int)uVar5 < (int)uVar2) goto LAB_0003faec;
LAB_0003f9d0:
    uVar5 = uVar4 - (uVar9 + (uVar1 < uVar3));
    uVar3 = uVar1 - uVar3;
    if (0x7fffffff < uVar5) goto LAB_0003fb34;
  }
  uVar4 = uVar5;
  uVar1 = uVar3;
  if (uVar1 == 0 && uVar4 == 0) {
LAB_0003fb78:
    return (f64)((double)x * 0.0);
  }
LAB_0003fb34:
  uVar3 = uVar4;
  if (uVar4 >> 0x14 == 0) {
    do {
      uVar4 = uVar3 << 1 | uVar1 >> 0x1f;
      uVar6 = uVar6 - 1;
      uVar1 = uVar1 << 1;
      bVar10 = uVar3 < 0x80000;
      uVar3 = uVar4;
    } while (bVar10);
  }
  if (0 < (int)uVar6) {
    return (f64)CONCAT44(uVar4 - 0x100000 | uVar6 << 0x14 | uVar8 & 0x80000000,uVar1);
  }
  uVar5 = 1 - uVar6;
  uVar1 = uVar1 >> (uVar5 & 0xff) | uVar4 << (0x20 - uVar5 & 0xff);
  uVar3 = -uVar6 - 0x1f;
  if (-1 < (int)uVar3) {
    uVar1 = uVar4 >> (uVar3 & 0xff);
  }
  uVar4 = uVar4 >> (uVar5 & 0xff);
  if (-1 < (int)uVar3) {
    uVar4 = 0;
  }
  return (f64)CONCAT44(uVar4 | uVar8 & 0x80000000,uVar1);
}

