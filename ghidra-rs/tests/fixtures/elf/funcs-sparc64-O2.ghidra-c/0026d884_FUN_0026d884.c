
/* WARNING: Removing unreachable block (ram,0x0026dc4c) */
/* WARNING: Removing unreachable block (ram,0x0026d884) */
/* WARNING: Removing unreachable block (ram,0x0026dbc0) */
/* WARNING: Removing unreachable block (ram,0x0026daf8) */
/* WARNING: Removing unreachable block (ram,0x0026db14) */
/* WARNING: Removing unreachable block (ram,0x0026da94) */
/* WARNING: Removing unreachable block (ram,0x0026db84) */
/* WARNING: Removing unreachable block (ram,0x0026dbf8) */
/* WARNING: Removing unreachable block (ram,0x0026dc0c) */
/* WARNING: Removing unreachable block (ram,0x0026da34) */

undefined4 * FUN_0026d884(uint param_1,uint param_2)

{
  int iVar1;
  ulonglong uVar2;
  longlong lVar3;
  undefined4 *puVar4;
  ulonglong uVar5;
  longlong lVar6;
  uint uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  uint uVar11;
  uint local_res7ef;
  uint local_res7f3;
  
  uVar8 = (ulonglong)(param_1 >> 0x17) & 0xff;
  uVar9 = (ulonglong)(param_2 >> 0x17) & 0xff;
  puVar4 = (undefined4 *)((ulonglong)(param_2 ^ param_1) & 0x80000000);
  uVar5 = (ulonglong)param_1 & 0x7fffff;
  uVar10 = (ulonglong)param_2 & 0x7fffff;
  if ((0xffffff01 < (int)uVar8 - 0xffU) && (0xffffff01 < (int)uVar9 - 0xffU)) {
    lVar3 = 0;
LAB_0026d8f4:
    uVar10 = uVar10 | 0x800000;
    lVar3 = lVar3 + (uVar8 - uVar9);
    uVar8 = uVar10 * -0x100 + 0x7504f333 & 0xffffffff;
    uVar9 = uVar10 * 0x100 & 0xffffffff;
    uVar8 = (-(uVar8 * uVar9 >> 0x20) & 0xffffffff) * uVar8 >> 0x1f & 0xffffffff;
    uVar8 = (-(uVar8 * uVar9 >> 0x20) & 0xffffffff) * uVar8 >> 0x1f & 0xffffffff;
    uVar9 = (((-(uVar8 * uVar9 >> 0x20) & 0xffffffff) * uVar8 >> 0x1f) + 0xfffffffe & 0xffffffff) *
            ((uVar5 & 0x7fffffff) << 1 | 0x1000000);
    uVar8 = uVar9 >> 0x20;
    if (uVar9 < 0x100000000000000) {
      lVar3 = lVar3 + -1;
      iVar1 = (int)lVar3;
      lVar6 = uVar5 * 0x1000000 - uVar10 * uVar8;
    }
    else {
      uVar8 = uVar9 >> 0x21;
      iVar1 = (int)lVar3;
      lVar6 = uVar5 * 0x800000 - uVar8 * uVar10;
    }
    if (0x7f < iVar1) {
      return (undefined4 *)((ulonglong)puVar4 | 0x7f800000);
    }
    uVar7 = (uint)(lVar6 << 1);
    uVar11 = (uint)uVar10;
    if (-0x7f < (int)(uint)lVar3) {
      return (undefined4 *)
             ((uVar8 & 0xffffffff007fffff | (ulonglong)puVar4) + (ulonglong)(uVar11 <= uVar7) +
             (lVar3 + 0x7f) * 0x800000);
    }
    if ((int)(lVar3 + 0x7f) == 0) {
      if (0x7fffff < ((uint)uVar8 & 0x7fffff) + (uint)(uVar11 <= uVar7)) {
        return (undefined4 *)((ulonglong)puVar4 | 0x800000);
      }
    }
    else if ((uint)lVar3 < 0xffffff6a) {
      return puVar4;
    }
    return (undefined4 *)
           ((uVar8 + (uVar11 <= uVar7) & 0xffffffff) >> (0x82U - (char)lVar3 & 0x1f) &
            0xffffffff007fffff | (ulonglong)puVar4);
  }
  uVar7 = param_1 & 0x7fffffff;
  if (0x7f800000 < uVar7) {
    return (undefined4 *)((ulonglong)param_1 | 0x400000);
  }
  uVar11 = param_2 & 0x7fffffff;
  if (0x7f800000 < uVar11) {
    return (undefined4 *)((ulonglong)param_2 | 0x400000);
  }
  if (uVar7 == 0x7f800000) {
    if (uVar11 != 0x7f800000) {
      return (undefined4 *)((ulonglong)puVar4 | 0x7f800000);
    }
  }
  else {
    if (uVar11 == 0x7f800000) {
      return puVar4;
    }
    if (uVar7 != 0) {
      if (uVar11 == 0) {
        return (undefined4 *)((ulonglong)puVar4 | 0x7f800000);
      }
      local_res7ef = param_1;
      local_res7f3 = param_2;
      if (uVar7 < 0x800000) {
        if ((int)uVar5 == 0) {
          lVar3 = 0x20;
        }
        else {
          lVar3 = 0;
          __clzdi2();
        }
        uVar2 = lVar3 + 0x38U & 0x3f;
        uVar5 = uVar5 << ((byte)uVar2 & 0x1f);
        lVar3 = 1 - uVar2;
      }
      else {
        lVar3 = 0;
      }
      if (uVar11 < 0x800000) {
        if ((int)uVar10 == 0) {
          lVar6 = 0x20;
        }
        else {
          lVar6 = 0;
          __clzdi2();
        }
        uVar2 = lVar6 + 0x38U & 0x3f;
        uVar10 = uVar10 << ((byte)uVar2 & 0x1f);
        lVar3 = uVar2 + lVar3 + -1;
      }
      goto LAB_0026d8f4;
    }
    if (uVar11 != 0) {
      return puVar4;
    }
  }
  return &_LCPI253_0;
}

