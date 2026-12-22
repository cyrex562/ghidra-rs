
/* WARNING: Removing unreachable block (ram,0x0026f504) */
/* WARNING: Removing unreachable block (ram,0x0026f2b0) */
/* WARNING: Removing unreachable block (ram,0x0026f3e8) */
/* WARNING: Removing unreachable block (ram,0x0026f378) */
/* WARNING: Removing unreachable block (ram,0x0026f5e8) */
/* WARNING: Removing unreachable block (ram,0x0026f3b0) */
/* WARNING: Removing unreachable block (ram,0x0026f5d0) */
/* WARNING: Removing unreachable block (ram,0x0026f364) */

ulonglong FUN_0026f2b0(ulonglong param_1,ulonglong param_2)

{
  byte bVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  uint uVar9;
  ulonglong uVar8;
  uint uVar10;
  
  uVar10 = (uint)param_1 & 0x7fff;
  uVar9 = (uint)param_2 & 0x7fff;
  if (((uVar10 - 0x7c00 & 0xffff) < 0x8401) || ((uVar9 - 0x7c00 & 0xffff) < 0x8401)) {
    if (0x7c00 < uVar10) {
      return param_1 | 0x200;
    }
    if (0x7c00 < uVar9) {
      return param_2 | 0x200;
    }
    if (uVar10 == 0x7c00) {
      if ((((uint)param_2 ^ (uint)param_1) & 0xffff) == 0x8000) {
        param_1 = 0x7e00;
      }
      return param_1;
    }
    if (uVar9 == 0x7c00) {
      return param_2;
    }
    if ((param_1 & 0x7fff) == 0) {
      if ((param_2 & 0x7fff) == 0) {
        return param_2 & param_1;
      }
      return param_2;
    }
    if ((param_2 & 0x7fff) == 0) {
      return param_1;
    }
  }
  uVar8 = param_1;
  uVar2 = param_2;
  if (uVar10 < uVar9) {
    uVar8 = param_2;
    uVar2 = param_1;
  }
  uVar7 = (uVar8 & 0xffffffff) >> 10 & 0x1f;
  uVar5 = (uVar2 & 0xffffffff) >> 10 & 0x1f;
  uVar4 = uVar8 & 0x3ff;
  if ((int)uVar7 == 0) {
    if ((int)uVar4 == 0) {
      lVar3 = 0x10;
    }
    else {
      lVar3 = 0;
      __clzdi2();
    }
    uVar7 = lVar3 + 0x1bU & 0x1f;
    uVar4 = uVar4 << (sbyte)uVar7;
    uVar7 = 1 - uVar7;
  }
  uVar6 = uVar2 & 0x3ff;
  if ((int)uVar5 == 0) {
    if ((int)(uVar2 & 0x3ff) == 0) {
      lVar3 = 0x10;
    }
    else {
      lVar3 = 0;
      __clzdi2();
    }
    uVar5 = lVar3 + 0x1bU & 0x1f;
    uVar6 = (uVar2 & 0x3ff) << (sbyte)uVar5;
    uVar5 = 1 - uVar5;
  }
  uVar10 = (int)((param_2 ^ param_1) << 0x10) >> 0x10;
  uVar4 = uVar4 << 3;
  uVar2 = uVar6 << 3 | 0x2000;
  if ((int)uVar7 == (int)uVar5) {
LAB_0026f474:
    if (-1 < (int)uVar10) goto LAB_0026f484;
LAB_0026f4cc:
    if (((uint)uVar4 & 0xffff | 0x2000) == ((uint)uVar2 & 0xffff)) {
      return 0;
    }
    uVar4 = (uVar4 | 0x2000) - uVar2;
    if (((uint)uVar4 & 0xffff) < 0x2000) {
      lVar3 = uVar4 << 0x30;
      __clzdi2();
      uVar4 = uVar4 << ((byte)(lVar3 + -2) & 0x1f);
      uVar7 = uVar7 - (lVar3 + -2);
      goto LAB_0026f534;
    }
  }
  else {
    if ((uint)(uVar7 - uVar5) < 0x10) {
      bVar1 = (byte)(uVar7 - uVar5);
      uVar2 = (uVar6 << 3 & 0xffff | 0x2000) >> (bVar1 & 0x1f) |
              (ulonglong)((uVar2 << (-bVar1 & 0xf) & 0xffff) != 0);
      goto LAB_0026f474;
    }
    uVar2 = 1;
    if (0x7fffffff < uVar10) goto LAB_0026f4cc;
LAB_0026f484:
    uVar4 = uVar2 + (uVar4 | 0x2000);
    if ((uVar4 & 0x4000) != 0) {
      uVar4 = (uVar4 & 0xfffe) >> 1 | uVar2 & 1;
      uVar7 = uVar7 + 1;
    }
  }
  if (0x1e < (int)uVar7) {
    return uVar8 & 0x8000 | 0x7c00;
  }
LAB_0026f534:
  if ((int)uVar7 < 1) {
    return (uVar4 & 0xffff) >> (4U - (char)uVar7 & 0x1f) | uVar8 & 0x8000;
  }
  uVar10 = (uint)uVar4 & 7;
  uVar2 = (uVar7 << 10 | (uVar4 & 0xffffffff) >> 3 & 0x3ff | uVar8 & 0x8000) +
          (ulonglong)(4 < uVar10);
  return (uVar10 == 4 & uVar2) + uVar2;
}

