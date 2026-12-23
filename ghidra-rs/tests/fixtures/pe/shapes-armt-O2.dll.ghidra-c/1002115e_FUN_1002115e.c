
undefined4 FUN_1002115e(void)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  ulonglong in_d0;
  ulonglong uVar13;
  ulonglong in_d1;
  
  uVar4 = (uint)(in_d0 >> 0x20);
  uVar2 = (uint)in_d0;
  uVar12 = (uint)(in_d1 >> 0x20);
  uVar5 = (uint)in_d1;
  uVar8 = uVar4 & 0x7fffffff;
  uVar10 = uVar12 & 0x7fffffff;
  if ((uVar8 + 0x80100000 < 0x80100001 && (uVar2 != 0) <= uVar8) ||
     (uVar10 + 0x80100000 < 0x80100001 && (uVar5 != 0) <= uVar10)) {
    if (0x7ff00000 < uVar8 || uVar8 + 0x80100000 < (uint)(uVar2 != 0)) {
      uVar13 = in_d0 & 0xffffffff;
      goto LAB_10020ebc;
    }
    if (0x7ff00000 < uVar10 || uVar10 + 0x80100000 < (uint)(uVar5 != 0)) {
      uVar13 = in_d1 & 0xffffffff;
      goto LAB_10020ebc;
    }
    if (uVar8 == 0x7ff00000 && uVar2 == 0) {
      if (uVar5 == uVar2 && (uVar4 ^ uVar12) == 0x80000000) {
        in_d0 = 0;
      }
      uVar13 = in_d0;
      goto LAB_10020ebc;
    }
    uVar13 = in_d1;
    if (uVar10 == 0x7ff00000 && uVar5 == 0) goto LAB_10020ebc;
    if (uVar2 == 0 && (in_d0 & 0x7fffffff00000000) == 0) {
      if (uVar5 == 0 && (in_d1 & 0x7fffffff00000000) == 0) {
        uVar13 = (ulonglong)(uVar5 & uVar2);
      }
      goto LAB_10020ebc;
    }
    uVar13 = in_d0;
    if (uVar5 == 0 && (in_d1 & 0x7fffffff00000000) == 0) goto LAB_10020ebc;
  }
  uVar7 = uVar4;
  uVar6 = uVar12;
  uVar1 = uVar2;
  if (uVar8 <= uVar10 && (uint)(uVar5 <= uVar2) <= uVar8 - uVar10) {
    uVar7 = uVar12;
    uVar6 = uVar4;
    uVar1 = uVar5;
    uVar5 = uVar2;
  }
  uVar8 = (uVar7 & 0x7fffffff) >> 0x14;
  uVar7 = uVar7 & 0xfffff;
  uVar10 = (uVar6 & 0x7fffffff) >> 0x14;
  if (uVar8 == 0) {
    iVar3 = LZCOUNT(uVar1) + 0x20;
    if (uVar7 != 0) {
      iVar3 = LZCOUNT(uVar7);
    }
    uVar2 = iVar3 + 0x75U & 0x7f;
    uVar8 = 1 - uVar2;
    uVar7 = uVar1 >> (0x20 - uVar2 & 0xff) | uVar7 << uVar2;
    uVar9 = uVar2 - 0x20;
    if (-1 < (int)uVar9) {
      uVar7 = uVar1 << (uVar9 & 0xff);
    }
    uVar1 = uVar1 << uVar2;
    if (-1 < (int)uVar9) {
      uVar1 = 0;
    }
  }
  uVar2 = uVar6 & 0xfffff;
  if (uVar10 == 0) {
    uVar6 = uVar6 & 0xfffff;
    iVar3 = LZCOUNT(uVar5) + 0x20;
    if (uVar6 != 0) {
      iVar3 = LZCOUNT(uVar6);
    }
    uVar9 = iVar3 + 0x75U & 0x7f;
    uVar10 = 1 - uVar9;
    uVar2 = uVar5 >> (0x20 - uVar9 & 0xff) | uVar6 << uVar9;
    uVar6 = uVar9 - 0x20;
    if (-1 < (int)uVar6) {
      uVar2 = uVar5 << (uVar6 & 0xff);
    }
    uVar5 = uVar5 << uVar9;
    if (-1 < (int)uVar6) {
      uVar5 = 0;
    }
  }
  uVar6 = uVar5 << 3;
  uVar5 = uVar2 << 3 | uVar5 >> 0x1d | 0x800000;
  if (uVar8 != uVar10) {
    uVar10 = uVar8 - uVar10;
    if (uVar10 < 0x40) {
      uVar9 = -uVar10 & 0x3f;
      uVar2 = uVar9 - 0x20;
      uVar11 = uVar6 >> (0x20 - uVar9 & 0xff) | uVar5 << uVar9;
      if (-1 < (int)uVar2) {
        uVar11 = uVar6 << (uVar2 & 0xff);
      }
      iVar3 = uVar6 << uVar9;
      if (-1 < (int)uVar2) {
        iVar3 = 0;
      }
      uVar6 = uVar6 >> (uVar10 & 0xff) | uVar5 << (0x20 - uVar10 & 0xff);
      uVar2 = uVar10 - 0x20;
      if (-1 < (int)uVar2) {
        uVar6 = uVar5 >> (uVar2 & 0xff);
      }
      uVar5 = uVar5 >> (uVar10 & 0xff);
      uVar6 = uVar6 | (iVar3 != 0 || uVar11 != 0);
      if (-1 < (int)uVar2) {
        uVar5 = 0;
      }
    }
    else {
      uVar5 = 0;
      uVar6 = 1;
    }
  }
  uVar10 = uVar7 << 3 | uVar1 >> 0x1d | 0x800000;
  uVar1 = uVar1 * 8;
  if ((int)(uVar12 ^ uVar4) < 0) {
    uVar12 = uVar1 - uVar6;
    uVar4 = (uVar10 - uVar5) - (uint)(uVar1 < uVar6);
    uVar13 = 0;
    if (uVar10 == uVar5 && uVar1 == uVar6) goto LAB_10020ebc;
    if (uVar4 >> 0x17 != 0) goto LAB_10020dfe;
    iVar3 = LZCOUNT(uVar12) + 0x20;
    if (uVar4 != 0) {
      iVar3 = LZCOUNT(uVar4);
    }
    uVar10 = iVar3 - 8;
    uVar8 = uVar8 - uVar10;
    uVar5 = iVar3 - 0x28;
    uVar4 = uVar4 << (uVar10 & 0xff) | uVar12 >> (0x28U - iVar3 & 0xff);
    if (-1 < (int)uVar5) {
      uVar4 = uVar12 << (uVar5 & 0xff);
    }
    uVar12 = uVar12 << (uVar10 & 0xff);
    if (-1 < (int)uVar5) {
      uVar12 = 0;
    }
  }
  else {
    uVar12 = uVar6 + uVar1;
    uVar4 = uVar5 + uVar10 + CARRY4(uVar6,uVar1);
    if ((int)(uVar4 * 0x80) < 0) {
      uVar5 = uVar4 & 1;
      uVar4 = uVar4 >> 1;
      uVar8 = uVar8 + 1;
      uVar12 = (uint)(uVar5 != 0) << 0x1f | uVar12 >> 1 | uVar6 & 1;
    }
LAB_10020dfe:
    if (0x7fe < (int)uVar8) {
      uVar13 = 0;
      goto LAB_10020ebc;
    }
  }
  if ((int)uVar8 < 1) {
    uVar5 = uVar12 >> (4 - uVar8 & 0xff) | uVar4 << (0x20 - (4 - uVar8) & 0xff);
    if (-1 < (int)(-uVar8 - 0x1c)) {
      uVar5 = uVar4 >> (-uVar8 - 0x1c & 0xff);
    }
    uVar13 = (ulonglong)uVar5;
  }
  else {
    uVar4 = uVar12 >> 3 | uVar4 << 0x1d;
    uVar5 = uVar4 + 1;
    if ((uVar12 & 7) < 5) {
      uVar5 = uVar4;
    }
    uVar4 = (uVar5 & 1) + uVar5;
    if ((uVar12 & 7) != 4) {
      uVar4 = uVar5;
    }
    uVar13 = (ulonglong)uVar4;
  }
LAB_10020ebc:
  return (int)uVar13;
}

