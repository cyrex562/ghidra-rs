
/* WARNING: Removing unreachable block (ram,0x004720e4) */
/* WARNING: Removing unreachable block (ram,0x00471de4) */
/* WARNING: Removing unreachable block (ram,0x0047207c) */
/* WARNING: Removing unreachable block (ram,0x00472094) */
/* WARNING: Removing unreachable block (ram,0x00471fc8) */
/* WARNING: Removing unreachable block (ram,0x00471f4c) */
/* WARNING: Removing unreachable block (ram,0x00471f78) */
/* WARNING: Removing unreachable block (ram,0x00472040) */
/* WARNING: Removing unreachable block (ram,0x004720a4) */
/* WARNING: Removing unreachable block (ram,0x00471ef8) */

undefined4 * __mulsf3(uint param_1,uint param_2)

{
  int iVar1;
  ulonglong uVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  longlong lVar6;
  undefined4 *puVar7;
  ulonglong uVar8;
  longlong lVar9;
  ulonglong uVar10;
  byte bVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  uint local_res7ef;
  uint local_res7f3;
  
  uVar8 = (ulonglong)(param_1 >> 0x17) & 0xff;
  uVar10 = (ulonglong)(param_2 >> 0x17) & 0xff;
  puVar7 = (undefined4 *)((ulonglong)(param_2 ^ param_1) & 0x80000000);
  uVar12 = (ulonglong)param_1 & 0x7fffff;
  uVar13 = (ulonglong)param_2 & 0x7fffff;
  if ((0xffffff01 < (int)uVar8 - 0xffU) && (0xffffff01 < (int)uVar10 - 0xffU)) {
    lVar6 = 0;
LAB_00471e54:
    uVar12 = ((uVar13 & 0xffffff) << 8 | 0x80000000) * (uVar12 & 0xffffffff | 0x800000);
    uVar13 = uVar12 >> 0x20;
    lVar6 = uVar8 + uVar10 + lVar6;
    lVar9 = lVar6 + -0x7f;
    if ((uVar12 & 0x80000000000000) == 0) {
      uVar13 = uVar13 << 1 | (uVar12 & 0xffffffff) >> 0x1f;
      iVar1 = (int)lVar9;
      uVar12 = uVar12 * 2;
    }
    else {
      lVar9 = lVar6 + -0x7e;
      iVar1 = (int)lVar9;
    }
    if (0xfe < iVar1) {
      return (undefined4 *)((ulonglong)puVar7 | 0x7f800000);
    }
    if ((int)lVar9 < 1) {
      if (0x1f < (uint)(1 - lVar9)) {
        return puVar7;
      }
      bVar3 = (char)lVar9 - 1U & 0x1f;
      bVar11 = (byte)(1 - lVar9);
      uVar8 = (uVar13 & 0xffffffff) >> (bVar11 & 0x1f);
      uVar12 = uVar13 << bVar3 | (uVar12 & 0xffffffff) >> (bVar11 & 0x1f) |
               (ulonglong)((int)(uVar12 << bVar3) != 0);
    }
    else {
      uVar8 = lVar9 << 0x17 | uVar13 & 0xffffffff007fffff;
    }
    uVar8 = uVar8 + (0x80000000 < (uint)uVar12);
    uVar10 = 0;
    if ((uint)uVar12 == 0x80000000) {
      uVar10 = uVar8 & 1;
    }
    return (undefined4 *)(uVar10 + uVar8 | (ulonglong)puVar7);
  }
  uVar4 = param_1 & 0x7fffffff;
  if (0x7f800000 < uVar4) {
    return (undefined4 *)((ulonglong)param_1 | 0x400000);
  }
  uVar5 = param_2 & 0x7fffffff;
  if (0x7f800000 < uVar5) {
    return (undefined4 *)((ulonglong)param_2 | 0x400000);
  }
  if (uVar4 == 0x7f800000) {
    if (uVar5 != 0) {
      return (undefined4 *)((ulonglong)puVar7 | 0x7f800000);
    }
  }
  else {
    if (uVar5 != 0x7f800000) {
      if (uVar4 == 0) {
        return puVar7;
      }
      if (uVar5 == 0) {
        return puVar7;
      }
      local_res7ef = param_1;
      local_res7f3 = param_2;
      if (uVar4 < 0x800000) {
        if ((int)uVar12 == 0) {
          lVar6 = 0x20;
        }
        else {
          lVar6 = 0;
          __clzdi2();
        }
        uVar2 = lVar6 + 0x38U & 0x3f;
        uVar12 = uVar12 << ((byte)uVar2 & 0x1f);
        lVar6 = 1 - uVar2;
      }
      else {
        lVar6 = 0;
      }
      if (uVar5 < 0x800000) {
        if ((int)uVar13 == 0) {
          lVar9 = 0x20;
        }
        else {
          lVar9 = 0;
          __clzdi2();
        }
        uVar2 = lVar9 + 0x38U & 0x3f;
        uVar13 = uVar13 << ((byte)uVar2 & 0x1f);
        lVar6 = (lVar6 - uVar2) + 1;
      }
      goto LAB_00471e54;
    }
    if (uVar4 != 0) {
      return (undefined4 *)((ulonglong)puVar7 | 0x7f800000);
    }
  }
  return &_LCPI258_0;
}

