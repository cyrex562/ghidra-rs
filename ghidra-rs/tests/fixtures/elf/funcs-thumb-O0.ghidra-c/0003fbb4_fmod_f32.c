
f32 fmod_f32(f32 x,f32 y)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  bool bVar6;
  
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 bits_minus_1@[???]
                       Unresolved local var: u32 uy@[???]
                       Unresolved local var: u32 ux@[???]
                       Unresolved local var: u32 sx@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: u32 i@[???] */
  uVar4 = (uint)ABS((float)y) >> 0x17;
  uVar5 = (int)y * 2;
  uVar2 = (uint)ABS((float)x) >> 0x17;
  if (((uVar5 == 0) || (NAN((float)y))) || (uVar2 == 0xff)) {
    return (f32)(((float)x * (float)y) / ((float)x * (float)y));
  }
  if ((uint)((int)x << 1) <= uVar5) {
    if ((int)x * 2 == uVar5) {
      x = (f32)((float)x * DAT_0003fd54);
    }
    return x;
  }
  if (uVar2 == 0) {
    uVar2 = 0;
    uVar5 = (int)x << 9;
    if (-1 < (int)uVar5) {
      do {
        uVar2 = uVar2 - 1;
        uVar5 = uVar5 * 2;
      } while (uVar5 < 0x80000000);
    }
    uVar5 = (int)x << (1 - uVar2 & 0xff);
    if (uVar4 != 0) goto LAB_0003fc10;
LAB_0003fc80:
    uVar4 = 0;
    uVar1 = (int)y << 9;
    if (-1 < (int)uVar1) {
      do {
        uVar4 = uVar4 - 1;
        uVar1 = uVar1 * 2;
      } while (uVar1 < 0x80000000);
    }
    uVar1 = (int)y << (1 - uVar4 & 0xff);
    uVar3 = uVar2;
    if ((int)uVar2 <= (int)uVar4) goto LAB_0003fc20;
LAB_0003fcc0:
    do {
      uVar3 = uVar4;
      uVar4 = uVar5 - uVar1;
      if ((-1 < (int)uVar4) && (uVar5 = uVar4, uVar4 == 0)) goto LAB_0003fd34;
      uVar2 = uVar2 - 1;
      uVar5 = uVar5 * 2;
      uVar4 = uVar3;
    } while ((int)uVar3 < (int)uVar2);
    uVar1 = uVar5 - uVar1;
    if ((int)uVar1 < 0) goto LAB_0003fcf8;
  }
  else {
    uVar5 = (uint)x & 0x7fffff | 0x800000;
    if (uVar4 == 0) goto LAB_0003fc80;
LAB_0003fc10:
    uVar1 = (uint)y & 0x7fffff | 0x800000;
    uVar3 = uVar2;
    if ((int)uVar4 < (int)uVar2) goto LAB_0003fcc0;
LAB_0003fc20:
    uVar1 = uVar5 - uVar1;
    if (0x7fffffff < uVar1) goto LAB_0003fcf8;
  }
  uVar5 = uVar1;
  if (uVar1 == 0) {
LAB_0003fd34:
    return (f32)((float)x * DAT_0003fd54);
  }
LAB_0003fcf8:
  uVar4 = uVar5;
  if (uVar5 >> 0x17 == 0) {
    do {
      uVar3 = uVar3 - 1;
      uVar5 = uVar4 << 1;
      bVar6 = uVar4 < 0x400000;
      uVar4 = uVar5;
    } while (bVar6);
  }
  if ((int)uVar3 < 1) {
    return (f32)(uVar5 >> (1 - uVar3 & 0xff) | (uint)x & 0x80000000);
  }
  return (f32)(uVar5 - 0x800000 | uVar3 << 0x17 | (uint)x & 0x80000000);
}

