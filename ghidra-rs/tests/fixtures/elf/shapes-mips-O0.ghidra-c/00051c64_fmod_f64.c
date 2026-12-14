
f64 fmod_f64(f64 x,f64 y)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  double in_f0_1;
  uint uVar11;
  double in_f2_3;
  
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 bits_minus_1@[???]
                       Unresolved local var: u64 uy@[???]
                       Unresolved local var: u64 i@[???]
                       Unresolved local var: u64 ux@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: i32 ex@[???] */
  uVar3 = SUB84(in_f2_3,0);
  uVar8 = (uint)((ulonglong)in_f2_3 >> 0x20);
  uVar6 = uVar8 << 1 | uVar3 >> 0x1f;
  if ((uVar3 << 1 == 0 && uVar6 == 0) || (NAN(in_f2_3))) {
LAB_00051d4c:
    return (f64)((in_f0_1 * in_f2_3) / (in_f0_1 * in_f2_3));
  }
  uVar11 = (uint)((ulonglong)in_f0_1 >> 0x20);
  uVar4 = (uVar11 & 0x7fffffff) >> 0x14;
  if (uVar4 == 0x7ff) goto LAB_00051d4c;
  uVar5 = SUB84(in_f0_1,0);
  uVar9 = uVar11 << 1 | uVar5 >> 0x1f;
  uVar7 = uVar9 ^ uVar6;
  bVar1 = uVar6 < uVar9;
  if (uVar7 == 0) {
    bVar1 = uVar3 << 1 < uVar5 << 1;
  }
  if (!bVar1) {
    if (((uVar5 ^ uVar3) & 0x7fffffff) == 0 && uVar7 == 0) {
      return (f64)(in_f0_1 * 0.0);
    }
    return (f64)in_f0_1;
  }
  uVar6 = (uVar8 & 0x7fffffff) >> 0x14;
  if (uVar4 == 0) {
    uVar7 = uVar11 << 0xc | uVar5 >> 0x14;
    if ((int)uVar7 < 0) {
      uVar4 = 0;
    }
    else {
      uVar9 = uVar5 << 0xc;
      uVar4 = 0;
      do {
        uVar10 = uVar9 >> 0x1f;
        uVar9 = uVar9 << 1;
        uVar7 = uVar7 << 1 | uVar10;
        uVar4 = uVar4 - 1;
      } while (-1 < (int)uVar7);
    }
    uVar7 = 1 - uVar4;
    uVar10 = uVar5 << (uVar7 & 0x1f);
    uVar9 = uVar5 >> 1;
    uVar5 = uVar10;
    if ((uVar7 & 0x20) != 0) {
      uVar5 = 0;
    }
    uVar9 = uVar11 << (uVar7 & 0x1f) | uVar9 >> ((uVar7 ^ 0x1f) & 0x1f);
    if ((uVar7 & 0x20) != 0) {
      uVar9 = uVar10;
    }
    if (uVar6 == 0) goto LAB_00051df8;
LAB_00051d00:
    uVar8 = uVar8 & 0xfffff | 0x100000;
    if ((int)uVar6 < (int)uVar4) {
LAB_00051e9c:
      do {
        uVar7 = (uVar9 - uVar8) - (uint)(uVar5 < uVar3);
        if (-1 < (int)uVar7) {
          uVar5 = uVar5 - uVar3;
          uVar9 = uVar7;
          if (uVar5 == 0 && uVar7 == 0) {
            return (f64)(in_f0_1 * 0.0);
          }
        }
        uVar4 = uVar4 - 1;
        uVar9 = uVar9 << 1 | uVar5 >> 0x1f;
        uVar5 = uVar5 << 1;
      } while ((int)uVar6 < (int)uVar4);
      uVar8 = (uVar9 - uVar8) - (uint)(uVar5 < uVar3);
      uVar4 = uVar6;
      goto joined_r0x00051ee0;
    }
  }
  else {
    uVar9 = uVar11 & 0xfffff | 0x100000;
    if (uVar6 != 0) goto LAB_00051d00;
LAB_00051df8:
    uVar7 = uVar8 << 0xc | uVar3 >> 0x14;
    if ((int)uVar7 < 0) {
      uVar6 = 0;
    }
    else {
      uVar10 = uVar3 << 0xc;
      uVar6 = 0;
      do {
        uVar2 = uVar10 >> 0x1f;
        uVar10 = uVar10 << 1;
        uVar7 = uVar7 << 1 | uVar2;
        uVar6 = uVar6 - 1;
      } while (-1 < (int)uVar7);
    }
    uVar7 = 1 - uVar6;
    uVar10 = uVar3 << (uVar7 & 0x1f);
    uVar8 = uVar8 << (uVar7 & 0x1f) | (uVar3 >> 1) >> ((uVar7 ^ 0x1f) & 0x1f);
    uVar3 = uVar10;
    if ((uVar7 & 0x20) != 0) {
      uVar3 = 0;
      uVar8 = uVar10;
    }
    if ((int)uVar6 < (int)uVar4) goto LAB_00051e9c;
  }
  uVar8 = (uVar9 - uVar8) - (uint)(uVar5 < uVar3);
joined_r0x00051ee0:
  if (-1 < (int)uVar8) {
    uVar5 = uVar5 - uVar3;
    uVar9 = uVar8;
    if (uVar5 == 0 && uVar8 == 0) {
      return (f64)(in_f0_1 * 0.0);
    }
  }
  uVar3 = uVar9 >> 0x14;
  while (uVar3 == 0) {
    uVar6 = uVar5 >> 0x1f;
    uVar5 = uVar5 << 1;
    uVar4 = uVar4 - 1;
    uVar3 = uVar9 >> 0x13;
    uVar9 = uVar9 << 1 | uVar6;
  }
  if ((int)uVar4 < 1) {
    uVar4 = 1 - uVar4;
    uVar6 = uVar9 >> (uVar4 & 0x1f);
    uVar3 = uVar6;
    uVar5 = (uVar9 << 1) << ((uVar4 ^ 0x1f) & 0x1f) | uVar5 >> (uVar4 & 0x1f);
    if ((uVar4 & 0x20) != 0) {
      uVar3 = 0;
      uVar5 = uVar6;
    }
  }
  else {
    uVar3 = uVar9 - 0x100000 | uVar4 << 0x14;
  }
  return (f64)CONCAT44(uVar3 | uVar11 & 0x80000000,uVar5);
}

