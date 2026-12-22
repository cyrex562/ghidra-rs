
/* WARNING: Removing unreachable block (ram,0x0027093c) */
/* WARNING: Removing unreachable block (ram,0x002706d0) */
/* WARNING: Removing unreachable block (ram,0x00270848) */
/* WARNING: Removing unreachable block (ram,0x002707d0) */
/* WARNING: Removing unreachable block (ram,0x00270a44) */
/* WARNING: Removing unreachable block (ram,0x002707bc) */
/* WARNING: Removing unreachable block (ram,0x00270810) */
/* WARNING: Removing unreachable block (ram,0x00270a00) */
/* WARNING: Removing unreachable block (ram,0x00270798) */

ulonglong FUN_002706d0(uint param_1,uint param_2)

{
  byte bVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  uint uVar9;
  ulonglong uVar8;
  ulonglong uVar10;
  
  uVar5 = (ulonglong)param_1;
  uVar6 = (ulonglong)param_2;
  uVar4 = uVar5 & 0x7fffffff;
  uVar7 = (uint)uVar4;
  uVar9 = param_2 & 0x7fffffff;
  if ((uVar7 + 0x80800000 < 0x80800001) || (uVar9 + 0x80800000 < 0x80800001)) {
    if (0x7f800000 < uVar7) {
      return uVar5 | 0x400000;
    }
    if (0x7f800000 < uVar9) {
      return uVar6 | 0x400000;
    }
    if (uVar7 == 0x7f800000) {
      return (ulonglong)(param_2 ^ param_1);
    }
    if (uVar9 == 0x7f800000) {
      return uVar4;
    }
    if (uVar7 == 0) {
      if (uVar9 == 0) {
        return (ulonglong)(param_2 & param_1);
      }
      return uVar4;
    }
    if (uVar9 == 0) {
      return uVar4;
    }
  }
  uVar4 = uVar5;
  if (uVar7 < uVar9) {
    uVar4 = uVar6;
    uVar6 = uVar5;
  }
  uVar5 = uVar4 >> 0x17 & 0xff;
  uVar10 = uVar6 >> 0x17 & 0xff;
  uVar8 = uVar4 & 0x7fffff;
  if ((int)uVar5 == 0) {
    if ((int)uVar8 == 0) {
      lVar2 = 0x20;
    }
    else {
      lVar2 = 0;
      __clzdi2();
    }
    uVar5 = lVar2 + 0x38U & 0x3f;
    uVar8 = uVar8 << ((byte)uVar5 & 0x1f);
    uVar5 = 1 - uVar5;
  }
  uVar3 = uVar6 & 0x7fffff;
  if ((int)uVar10 == 0) {
    if ((int)(uVar6 & 0x7fffff) == 0) {
      lVar2 = 0x20;
    }
    else {
      lVar2 = 0;
      __clzdi2();
    }
    uVar10 = lVar2 + 0x38U & 0x3f;
    uVar3 = (uVar6 & 0x7fffff) << ((byte)uVar10 & 0x1f);
    uVar10 = 1 - uVar10;
  }
  uVar6 = uVar3 << 3 | 0x4000000;
  if ((int)uVar5 == (int)uVar10) {
LAB_002708c0:
    if (-1 < (int)(param_2 ^ param_1)) goto LAB_002708d0;
LAB_0027090c:
    uVar8 = uVar8 << 3 | 0x4000000;
    if ((int)uVar8 == (int)uVar6) {
      fzeros();
      return uVar5;
    }
    uVar8 = uVar8 - uVar6;
    if ((uint)uVar8 < 0x4000000) {
      lVar2 = uVar8 << 0x20;
      __clzdi2();
      uVar8 = uVar8 << ((byte)(lVar2 + -5) & 0x1f);
      uVar5 = uVar5 - (lVar2 + -5);
      goto LAB_00270978;
    }
  }
  else {
    if ((uint)(uVar5 - uVar10) < 0x20) {
      bVar1 = (byte)(uVar5 - uVar10);
      uVar6 = (uVar3 << 3 & 0xffffffff | 0x4000000) >> (bVar1 & 0x1f) |
              (ulonglong)((int)(uVar6 << (-bVar1 & 0x1f)) != 0);
      goto LAB_002708c0;
    }
    uVar6 = 1;
    if (0x7fffffff < (param_2 ^ param_1)) goto LAB_0027090c;
LAB_002708d0:
    uVar8 = uVar6 + (uVar8 << 3 | 0x4000000);
    if ((uVar8 & 0x8000000) != 0) {
      uVar8 = (uVar8 & 0xffffffff) >> 1 | uVar6 & 1;
      uVar5 = uVar5 + 1;
    }
  }
  if (0xfe < (int)uVar5) {
    return uVar4 & 0x80000000 | 0x7f800000;
  }
LAB_00270978:
  if ((int)uVar5 < 1) {
    return (uVar8 & 0xffffffff) >> (4U - (char)uVar5 & 0x1f) | uVar4 & 0x80000000;
  }
  uVar7 = (uint)uVar8 & 7;
  uVar4 = (uVar5 << 0x17 | (uVar8 & 0xffffffff) >> 3 & 0xffffffff007fffff | uVar4 & 0x80000000) +
          (ulonglong)(4 < uVar7);
  uVar6 = 0;
  if (uVar7 == 4) {
    uVar6 = uVar4 & 1;
  }
  return uVar6 + uVar4;
}

