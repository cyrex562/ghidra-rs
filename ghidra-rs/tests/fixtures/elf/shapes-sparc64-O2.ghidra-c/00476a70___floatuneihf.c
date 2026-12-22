
/* WARNING: Removing unreachable block (ram,0x00476c64) */
/* WARNING: Removing unreachable block (ram,0x00476dac) */
/* WARNING: Removing unreachable block (ram,0x00476c20) */
/* WARNING: Removing unreachable block (ram,0x00476a70) */
/* WARNING: Removing unreachable block (ram,0x00476c14) */
/* WARNING: Removing unreachable block (ram,0x00476da4) */
/* WARNING: Removing unreachable block (ram,0x00476ab0) */

ulonglong *
__floatuneihf(ulonglong local_res7ef,undefined8 param_2,ulonglong *param_3,ulonglong param_4)

{
  float fVar1;
  ushort uVar2;
  ulonglong *puVar3;
  ulonglong *puVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  uint uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  int *piVar11;
  uint uVar12;
  undefined4 uVar13;
  undefined8 uVar14;
  double dVar15;
  undefined4 local_res7df;
  undefined4 uStackX_7e3;
  undefined4 local_res7e7;
  undefined4 uStackX_7eb;
  ulonglong local_res7f7;
  
  uVar13 = (undefined4)((ulonglong)param_2 >> 0x20);
  if (param_4 == 0) {
    puVar3 = param_3;
    uVar10 = 1;
  }
  else {
    lVar5 = ((param_4 + 7 & 0x1fff8) >> 3) - 1;
    puVar3 = (ulonglong *)0x10;
    if ((int)lVar5 != 0) {
      puVar3 = (ulonglong *)(lVar5 << 0x30);
      __clzdi2();
    }
    uVar9 = 1L << (0x10U - (char)puVar3 & 0x1f) & 0xffffffff0001ffff;
    uVar10 = 0x10;
    if ((uint)uVar9 < 0x10) {
      uVar10 = uVar9;
    }
  }
  uVar9 = (((param_4 & 0xfff8) >> 3) + (ulonglong)((param_4 & 7) != 0) + uVar10) - 1 & -uVar10;
  uVar7 = uVar9 & 0xffff;
  uVar10 = uVar7 >> 2;
  if (uVar10 < 2) {
    puVar3 = (ulonglong *)0x0;
    if (uVar10 == 0) {
      return (ulonglong *)0x0;
    }
    if (uVar10 != 1) {
LAB_00476c30:
      if ((uVar9 & 0xffff) == 0) {
        lVar5 = 0;
      }
      else {
        lVar5 = 0;
        puVar4 = param_3;
        do {
          uVar10 = uVar10 - 1;
          uVar12 = *(uint *)puVar4;
          puVar3 = (ulonglong *)0x20;
          if (uVar12 != 0) {
            puVar3 = (ulonglong *)((ulonglong)uVar12 << 0x20);
            __clzdi2();
          }
          lVar5 = lVar5 + ((ulonglong)puVar3 & 0xffffffff);
        } while ((uVar12 == 0) && (puVar4 = (ulonglong *)((longlong)puVar4 + 4), uVar10 != 0));
      }
      uVar10 = uVar7 * 8 - lVar5;
      uVar6 = uVar10 - 0xd;
      if (uVar10 < uVar6) {
        uVar6 = 0;
      }
      uVar10 = uVar6 >> 5;
      if (uVar10 != 0) {
        lVar5 = uVar10 << 2;
        piVar11 = (int *)(uVar7 + (longlong)param_3);
        uVar12 = 1;
        do {
          piVar11 = piVar11 + -1;
          if (*piVar11 != 0) goto LAB_00476d14;
          lVar5 = lVar5 + -4;
        } while (lVar5 != 0);
      }
      uVar12 = 0;
      if ((*(uint *)((longlong)param_3 + (uVar10 ^ 0xffffffffffffffff) * 4 + uVar7) &
          ~(uint)(-1L << ((byte)uVar6 & 0x1f))) != 0) {
        uVar12 = 1;
      }
LAB_00476d14:
      if ((uVar9 & 0xffff) == 0) {
        param_3 = (ulonglong *)0x1;
      }
      lVar5 = uVar7 - (uVar6 >> 3);
      uVar2 = *(ushort *)((longlong)param_3 + lVar5 + -2) >> ((byte)uVar6 & 7);
      uVar8 = (uint)uVar2;
      if (0x7fffffff < (uint)((int)(uVar6 << 0x1d) >> 0x1d)) {
        uVar8 = (uint)*(byte *)((longlong)param_3 + lVar5 + -3) <<
                (0xd - (((char)((uVar6 << 0x1d) >> 0x18) >> 5) + 5U & 7) & 0x1f) | (uint)uVar2;
      }
      *(uint *)((ulonglong)&local_res7df | 4) = uVar8 & 0x1fff | uVar12;
      local_res7df = 0x43300000;
      dVar15 = (double)CONCAT44(0x43300000,uStackX_7e3) - 4503599627370496.0;
      __gnu_f2h_ieee(CONCAT44((int)((ulonglong)dVar15 >> 0x20),(float)dVar15));
      FUN_0046a1e8();
      return puVar3;
    }
    *(uint *)((ulonglong)&local_res7e7 | 4) = *(uint *)param_3;
    local_res7e7 = 0x43300000;
    dVar15 = (double)CONCAT44(0x43300000,uStackX_7eb) - 4503599627370496.0;
    uVar14 = CONCAT44((int)((ulonglong)dVar15 >> 0x20),(float)dVar15);
  }
  else if (uVar10 == 2) {
    local_res7ef = *param_3;
    local_res7f7 = local_res7ef & 1 | local_res7ef >> 1;
    fVar1 = (float)(longlong)local_res7ef;
    if ((longlong)local_res7ef < 0) {
      fVar1 = (float)local_res7ef;
    }
    uVar14 = CONCAT44((float)local_res7ef,fVar1);
  }
  else {
    if (uVar10 == 3) {
      uVar10 = *(ulonglong *)((longlong)param_3 + 4);
      puVar3 = (ulonglong *)(ulonglong)*(uint *)param_3;
    }
    else {
      if (uVar10 != 4) goto LAB_00476c30;
      puVar3 = (ulonglong *)*param_3;
      uVar10 = param_3[1];
    }
    __floatuntisf(puVar3,uVar10);
    uVar14 = CONCAT44(uVar13,uVar13);
  }
  __gnu_f2h_ieee(uVar14);
  return puVar3;
}

