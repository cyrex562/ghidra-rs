
/* WARNING: Removing unreachable block (ram,0x0026ef18) */
/* WARNING: Removing unreachable block (ram,0x0026eb6c) */
/* WARNING: Removing unreachable block (ram,0x0026eeb4) */
/* WARNING: Removing unreachable block (ram,0x0026eecc) */
/* WARNING: Removing unreachable block (ram,0x0026edf8) */
/* WARNING: Removing unreachable block (ram,0x0026ed80) */
/* WARNING: Removing unreachable block (ram,0x0026edac) */
/* WARNING: Removing unreachable block (ram,0x0026ee78) */
/* WARNING: Removing unreachable block (ram,0x0026eedc) */
/* WARNING: Removing unreachable block (ram,0x0026ed14) */

undefined8 * __muldf3(ulonglong param_1,ulonglong param_2)

{
  int iVar1;
  longlong lVar2;
  byte bVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined8 *puVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  longlong lVar10;
  undefined8 *puVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  byte bVar16;
  ulonglong local_res7ef;
  
  uVar7 = param_1 >> 0x34 & 0x7ff;
  uVar8 = param_2 >> 0x34 & 0x7ff;
  uVar15 = (param_2 ^ param_1) & 0x8000000000000000;
  puVar11 = (undefined8 *)(param_1 & 0xfffffffffffff);
  uVar13 = param_2 & 0xfffffffffffff;
  if ((0xfffff801 < (int)uVar7 - 0x7ffU) && (0xfffff801 < (int)uVar8 - 0x7ffU)) {
    lVar10 = 0;
LAB_0026ec00:
    lVar2 = (uVar13 & 0x1fffff) * 0x800;
    uVar4 = lVar2 * ((ulonglong)puVar11 & 0xffffffff);
    uVar14 = (uVar13 & 0x1fffffffffffff) >> 0x15 | 0x80000000;
    uVar13 = uVar14 * ((ulonglong)puVar11 & 0xffffffff);
    uVar12 = (ulonglong)puVar11 >> 0x20 | 0x100000;
    uVar9 = uVar12 * lVar2;
    uVar5 = (uVar13 & 0xffffffff) + (uVar4 >> 0x20) + (uVar9 & 0xffffffff);
    puVar11 = (undefined8 *)(uVar5 << 0x20 | uVar4 & 0xffffffff);
    uVar13 = (uVar9 >> 0x20) + uVar14 * uVar12 + (uVar13 >> 0x20) + (uVar5 >> 0x20);
    lVar10 = uVar7 + uVar8 + lVar10;
    lVar2 = lVar10 + -0x3ff;
    if ((uVar13 & 0x10000000000000) == 0) {
      uVar13 = uVar13 * 2 | (uVar5 & 0xffffffff) >> 0x1f;
      iVar1 = (int)lVar2;
      puVar11 = (undefined8 *)((longlong)puVar11 << 1);
    }
    else {
      lVar2 = lVar10 + -0x3fe;
      iVar1 = (int)lVar2;
    }
    if (0x7fe < iVar1) {
      return (undefined8 *)(uVar15 | 0x7ff0000000000000);
    }
    if ((int)lVar2 < 1) {
      if (0x3f < (uint)(1 - lVar2)) {
        return puVar11;
      }
      bVar3 = (char)lVar2 - 1U & 0x3f;
      bVar16 = (byte)(1 - lVar2);
      uVar7 = uVar13 >> (bVar16 & 0x3f);
      puVar11 = (undefined8 *)
                (uVar13 << bVar3 | (ulonglong)puVar11 >> (bVar16 & 0x3f) |
                (ulonglong)((longlong)puVar11 << bVar3 != 0));
    }
    else {
      uVar7 = lVar2 << 0x34 | uVar13 & 0xfffffffffffff;
    }
    uVar7 = uVar7 + ((undefined8 *)0x8000000000000000 < puVar11);
    uVar8 = 0;
    if (puVar11 == (undefined8 *)0x8000000000000000) {
      uVar8 = uVar7 & 1;
    }
    return (undefined8 *)(uVar8 + uVar7 | uVar15);
  }
  uVar4 = param_1 & 0x7fffffffffffffff;
  if (0x7ff0000000000000 < uVar4) {
    return (undefined8 *)(param_1 | 0x8000000000000);
  }
  uVar5 = param_2 & 0x7fffffffffffffff;
  if (0x7ff0000000000000 < uVar5) {
    return (undefined8 *)(param_2 | 0x8000000000000);
  }
  if (uVar4 == 0x7ff0000000000000) {
    if (uVar5 != 0) {
      return (undefined8 *)(uVar15 | 0x7ff0000000000000);
    }
  }
  else {
    if (uVar5 != 0x7ff0000000000000) {
      if (uVar4 == 0) {
        return puVar11;
      }
      if (uVar5 == 0) {
        return puVar11;
      }
      local_res7ef = param_1;
      if (uVar4 < 0x10000000000000) {
        if (puVar11 == (undefined8 *)0x0) {
          puVar6 = (undefined8 *)0x40;
        }
        else {
          puVar6 = puVar11;
          __clzdi2();
        }
        uVar4 = (longlong)puVar6 + 0x75U & 0x7f;
        puVar11 = (undefined8 *)((longlong)puVar11 << ((byte)uVar4 & 0x3f));
        lVar10 = 1 - uVar4;
      }
      else {
        lVar10 = 0;
      }
      if (uVar5 < 0x10000000000000) {
        if (uVar13 == 0) {
          uVar4 = 0x40;
        }
        else {
          uVar4 = uVar13;
          __clzdi2();
        }
        uVar4 = uVar4 + 0x75 & 0x7f;
        uVar13 = uVar13 << ((byte)uVar4 & 0x3f);
        lVar10 = (lVar10 - uVar4) + 1;
      }
      goto LAB_0026ec00;
    }
    if (uVar4 != 0) {
      return (undefined8 *)(uVar15 | 0x7ff0000000000000);
    }
  }
  return &_LCPI257_0;
}

