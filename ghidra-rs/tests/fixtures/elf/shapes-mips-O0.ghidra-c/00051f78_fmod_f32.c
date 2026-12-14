
/* WARNING: Unknown calling convention */

f32 fmod_f32(f32 x,f32 y)

{
  uint uVar1;
  f32 fVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 bits_minus_1@[???]
                       Unresolved local var: u32 ux@[???]
                       Unresolved local var: u32 sx@[???]
                       Unresolved local var: u32 uy@[???]
                       Unresolved local var: u32 i@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: i32 ex@[???] */
  if ((((int)y << 1 == 0) || (NAN((float)y))) ||
     (uVar3 = (uint)ABS((float)x) >> 0x17, uVar3 == 0xff)) {
    return (f32)(((float)x * (float)y) / ((float)x * (float)y));
  }
  if ((uint)((int)x << 1) <= (uint)((int)y << 1)) {
    if ((((uint)x ^ (uint)y) & 0x7fffffff) == 0) {
      return (f32)((float)x * 0.0);
    }
    return x;
  }
  uVar1 = (uint)ABS((float)y) >> 0x17;
  if (uVar3 == 0) {
    uVar3 = 0;
    for (iVar6 = (int)x << 9; -1 < iVar6; iVar6 = iVar6 << 1) {
      uVar3 = uVar3 - 1;
    }
    uVar4 = (int)x << (1 - uVar3 & 0x1f);
    if (uVar1 == 0) goto LAB_00052064;
LAB_00051fe0:
    uVar5 = (uint)y & 0x7fffff | 0x800000;
    if ((int)uVar1 < (int)uVar3) {
LAB_000520bc:
      do {
        uVar7 = uVar4 - uVar5;
        if ((-1 < (int)uVar7) && (uVar4 = uVar7, uVar7 == 0)) {
          return (f32)((float)x * 0.0);
        }
        uVar3 = uVar3 - 1;
        uVar4 = uVar4 * 2;
      } while ((int)uVar1 < (int)uVar3);
      uVar5 = uVar4 - uVar5;
      uVar3 = uVar1;
      goto joined_r0x000520e4;
    }
  }
  else {
    uVar4 = (uint)x & 0x7fffff | 0x800000;
    if (uVar1 != 0) goto LAB_00051fe0;
LAB_00052064:
    iVar6 = (int)y << 9;
    if (iVar6 < 0) {
      uVar1 = 0;
    }
    else {
      uVar1 = 0;
      do {
        iVar6 = iVar6 << 1;
        uVar1 = uVar1 - 1;
      } while (-1 < iVar6);
    }
    uVar5 = (int)y << (1 - uVar1 & 0x1f);
    if ((int)uVar1 < (int)uVar3) goto LAB_000520bc;
  }
  uVar5 = uVar4 - uVar5;
joined_r0x000520e4:
  if (((int)uVar5 < 0) || (uVar4 = uVar5, uVar5 != 0)) {
    uVar1 = uVar4 >> 0x17;
    while (uVar1 == 0) {
      uVar3 = uVar3 - 1;
      uVar1 = uVar4 >> 0x16;
      uVar4 = uVar4 << 1;
    }
    if ((int)uVar3 < 1) {
      uVar4 = uVar4 >> (1 - uVar3 & 0x1f);
    }
    else {
      uVar4 = uVar4 - 0x800000 | uVar3 << 0x17;
    }
    fVar2 = (f32)(uVar4 | (uint)x & 0x80000000);
  }
  else {
    fVar2 = (f32)((float)x * 0.0);
  }
  return fVar2;
}

