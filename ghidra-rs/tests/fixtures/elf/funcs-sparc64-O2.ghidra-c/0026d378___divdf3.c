
/* WARNING: Removing unreachable block (ram,0x0026d810) */
/* WARNING: Removing unreachable block (ram,0x0026d378) */
/* WARNING: Removing unreachable block (ram,0x0026d7a0) */
/* WARNING: Removing unreachable block (ram,0x0026d6c4) */
/* WARNING: Removing unreachable block (ram,0x0026d6e0) */
/* WARNING: Removing unreachable block (ram,0x0026d65c) */
/* WARNING: Removing unreachable block (ram,0x0026d764) */
/* WARNING: Removing unreachable block (ram,0x0026d7c0) */
/* WARNING: Removing unreachable block (ram,0x0026d7d4) */
/* WARNING: Removing unreachable block (ram,0x0026d5e8) */

undefined8 * __divdf3(ulonglong param_1,ulonglong param_2)

{
  int iVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  longlong lVar7;
  undefined8 *puVar8;
  longlong lVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong local_res7ef;
  
  uVar13 = param_1 >> 0x34 & 0x7ff;
  uVar5 = param_2 >> 0x34 & 0x7ff;
  uVar12 = (param_2 ^ param_1) & 0x8000000000000000;
  puVar8 = (undefined8 *)(param_1 & 0xfffffffffffff);
  uVar10 = param_2 & 0xfffffffffffff;
  if ((0xfffff801 < (int)uVar13 - 0x7ffU) && (0xfffff801 < (int)uVar5 - 0x7ffU)) {
    lVar7 = 0;
LAB_0026d40c:
    puVar2 = (undefined8 *)(uVar10 | 0x10000000000000);
    uVar3 = 0x7504f333 - ((ulonglong)puVar2 >> 0x15) & 0xffffffff;
    uVar4 = (uVar10 & 0x1fffffffe00000 | 0x10000000000000) >> 0x15;
    uVar3 = (-(uVar3 * uVar4 >> 0x20) & 0xffffffff) * uVar3 >> 0x1f & 0xffffffff;
    uVar3 = (-(uVar3 * uVar4 >> 0x20) & 0xffffffff) * uVar3 >> 0x1f & 0xffffffff;
    uVar3 = ((-(uVar3 * uVar4 >> 0x20) & 0xffffffff) * uVar3 >> 0x1f) - 1 & 0xffffffff;
    uVar10 = -(uVar3 * uVar4 + (uVar3 * (uVar10 & 0x1fffff) * 0x800 >> 0x20));
    uVar11 = ((uVar10 >> 0x20) * uVar3 + ((uVar10 & 0xffffffff) * uVar3 >> 0x20)) - 2;
    lVar9 = ((ulonglong)puVar8 & 0x3fffffff) * 4;
    uVar10 = uVar11 & 0xffffffff;
    uVar3 = ((ulonglong)puVar8 & 0x3fffffffffffffff) >> 0x1e | 0x400000;
    uVar11 = uVar11 >> 0x20;
    uVar4 = uVar11 * lVar9;
    uVar6 = uVar10 * uVar3;
    uVar10 = (uVar6 >> 0x20) + uVar11 * uVar3 + (uVar4 >> 0x20) +
             ((uVar10 * lVar9 >> 0x20) + (uVar4 & 0xffffffff) + (uVar6 & 0xffffffff) >> 0x20);
    lVar7 = lVar7 + (uVar13 - uVar5);
    if (uVar10 < 0x20000000000000) {
      lVar7 = lVar7 + -1;
      iVar1 = (int)lVar7;
      lVar9 = ((longlong)puVar8 << 0x35) - uVar10 * (longlong)puVar2;
    }
    else {
      uVar10 = uVar10 >> 1;
      iVar1 = (int)lVar7;
      lVar9 = ((longlong)puVar8 << 0x34) - uVar10 * (longlong)puVar2;
    }
    if (0x3ff < iVar1) {
      return (undefined8 *)(uVar12 | 0x7ff0000000000000);
    }
    puVar8 = (undefined8 *)(lVar9 << 1);
    if (-0x3ff < (int)(uint)lVar7) {
      return (undefined8 *)
             ((uVar10 & 0xfffffffffffff | uVar12) + (ulonglong)(puVar2 <= puVar8) +
             (lVar7 + 0x3ff << 0x34));
    }
    if ((int)(lVar7 + 0x3ff) == 0) {
      uVar5 = (ulonglong)(puVar2 <= puVar8);
      if ((uVar10 & 0xfffffffffffff) + uVar5 == 0x10000000000000) {
        return (undefined8 *)(uVar12 | 0x10000000000000);
      }
    }
    else {
      if ((uint)lVar7 < 0xfffffbcd) {
        return puVar8;
      }
      uVar5 = (ulonglong)(puVar2 <= puVar8);
    }
    return (undefined8 *)(uVar10 + uVar5 >> (2U - (char)lVar7 & 0x3f) & 0xfffffffffffff | uVar12);
  }
  uVar3 = param_1 & 0x7fffffffffffffff;
  if (0x7ff0000000000000 < uVar3) {
    return (undefined8 *)(param_1 | 0x8000000000000);
  }
  uVar4 = param_2 & 0x7fffffffffffffff;
  if (0x7ff0000000000000 < uVar4) {
    return (undefined8 *)(param_2 | 0x8000000000000);
  }
  if (uVar3 == 0x7ff0000000000000) {
    if (uVar4 != 0x7ff0000000000000) {
      return (undefined8 *)(uVar12 | 0x7ff0000000000000);
    }
  }
  else {
    if (uVar4 == 0x7ff0000000000000) {
      return puVar8;
    }
    if (uVar3 != 0) {
      if (uVar4 == 0) {
        return (undefined8 *)(uVar12 | 0x7ff0000000000000);
      }
      local_res7ef = param_1;
      if (uVar3 < 0x10000000000000) {
        if (puVar8 == (undefined8 *)0x0) {
          puVar2 = (undefined8 *)0x40;
        }
        else {
          puVar2 = puVar8;
          __clzdi2();
        }
        uVar3 = (longlong)puVar2 + 0x75U & 0x7f;
        puVar8 = (undefined8 *)((longlong)puVar8 << ((byte)uVar3 & 0x3f));
        lVar7 = 1 - uVar3;
      }
      else {
        lVar7 = 0;
      }
      if (uVar4 < 0x10000000000000) {
        if (uVar10 == 0) {
          uVar3 = 0x40;
        }
        else {
          uVar3 = uVar10;
          __clzdi2();
        }
        uVar3 = uVar3 + 0x75 & 0x7f;
        uVar10 = uVar10 << ((byte)uVar3 & 0x3f);
        lVar7 = uVar3 + lVar7 + -1;
      }
      goto LAB_0026d40c;
    }
    if (uVar4 != 0) {
      return puVar8;
    }
  }
  return &_LCPI250_0;
}

