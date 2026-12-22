
/* WARNING: Removing unreachable block (ram,0x00478ef0) */
/* WARNING: Removing unreachable block (ram,0x0047901c) */
/* WARNING: Removing unreachable block (ram,0x00478ea4) */
/* WARNING: Removing unreachable block (ram,0x00478d48) */
/* WARNING: Removing unreachable block (ram,0x00478e98) */
/* WARNING: Removing unreachable block (ram,0x00479014) */
/* WARNING: Removing unreachable block (ram,0x00478d78) */

uint * __floateihf(undefined8 param_1,uint *param_2,ulonglong param_3)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  longlong lVar5;
  ulonglong uVar6;
  uint *puVar7;
  undefined8 uVar8;
  uint *puVar9;
  ulonglong uVar10;
  longlong lVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  undefined4 uVar16;
  int local_res7ef;
  
  uVar16 = (undefined4)((ulonglong)param_1 >> 0x20);
  if (param_3 == 0) {
    puVar7 = param_2;
    uVar10 = 1;
  }
  else {
    lVar11 = ((param_3 + 7 & 0x1fff8) >> 3) - 1;
    puVar7 = (uint *)0x10;
    if ((int)lVar11 != 0) {
      puVar7 = (uint *)(lVar11 << 0x30);
      __clzdi2();
    }
    uVar13 = 1L << (0x10U - (char)puVar7 & 0x1f) & 0xffffffff0001ffff;
    uVar10 = 0x10;
    if ((uint)uVar13 < 0x10) {
      uVar10 = uVar13;
    }
  }
  uVar10 = (((param_3 & 0xfff8) >> 3) + (ulonglong)((param_3 & 7) != 0) + uVar10) - 1 & -uVar10;
  uVar13 = uVar10 & 0xffff;
  uVar14 = uVar13 >> 2;
  if (uVar14 < 2) {
    puVar7 = (uint *)0x0;
    if (uVar14 == 0) {
      return (uint *)0x0;
    }
    if (uVar14 != 1) {
LAB_00478eb4:
      if ((uVar10 & 0xffff) == 0) {
        lVar11 = 0;
      }
      else {
        uVar2 = *param_2;
        lVar11 = 0;
        lVar5 = uVar14 - 1;
        puVar9 = param_2;
        do {
          uVar3 = *puVar9;
          uVar1 = uVar3 ^ (int)uVar2 >> 0x1f;
          puVar7 = (uint *)0x20;
          if (uVar1 != 0) {
            puVar7 = (uint *)((ulonglong)uVar1 << 0x20);
            __clzdi2();
          }
          lVar11 = lVar11 + ((ulonglong)puVar7 & 0xffffffff);
          if (uVar3 != (int)uVar2 >> 0x1f) break;
          puVar9 = puVar9 + 1;
          bVar4 = lVar5 != 0;
          lVar5 = lVar5 + -1;
        } while (bVar4);
      }
      uVar6 = (uVar13 << 3 | 1) - lVar11;
      uVar12 = uVar6 - 0xe;
      if (uVar6 < uVar12) {
        uVar12 = 0;
      }
      uVar6 = uVar12 >> 5;
      if (uVar6 != 0) {
        lVar11 = uVar6 << 2;
        puVar9 = param_2 + uVar14;
        uVar15 = 1;
        do {
          puVar9 = puVar9 + -1;
          if (*puVar9 != 0) goto LAB_00478fa4;
          lVar11 = lVar11 + -4;
        } while (lVar11 != 0);
      }
      uVar15 = 0;
      if ((param_2[(uVar14 - 1) - uVar6] & ~(uint)(-1L << ((byte)uVar12 & 0x1f))) != 0) {
        uVar15 = 1;
      }
LAB_00478fa4:
      if ((uVar10 & 0xffff) == 0) {
        param_2 = (uint *)0x1;
      }
      lVar11 = uVar13 - (uVar12 >> 3);
      uVar13 = uVar12 & 7;
      uVar10 = (ulonglong)(*(ushort *)((longlong)param_2 + lVar11 + -2) >> (sbyte)uVar13);
      if (2 < (uint)uVar13) {
        uVar10 = (ulonglong)*(byte *)((longlong)param_2 + (lVar11 - (uVar13 + 0x15 >> 3))) <<
                 (0xe - ((byte)uVar12 + 6 & 7) & 0x1f) | uVar10;
      }
      local_res7ef = (int)((uVar10 | uVar15) << 0x12) >> 0x12;
      __gnu_f2h_ieee(CONCAT44(local_res7ef,(float)local_res7ef));
      FUN_0046a1e8();
      return puVar7;
    }
    uVar8 = CONCAT44(*param_2,(float)(int)*param_2);
  }
  else if (uVar14 == 2) {
    uVar8 = CONCAT44((int)((ulonglong)*(longlong *)param_2 >> 0x20),(float)*(longlong *)param_2);
  }
  else {
    if (uVar14 == 3) {
      uVar8 = *(undefined8 *)(param_2 + 1);
      puVar7 = (uint *)(longlong)(int)*param_2;
    }
    else {
      if (uVar14 != 4) goto LAB_00478eb4;
      puVar7 = *(uint **)param_2;
      uVar8 = *(undefined8 *)(param_2 + 2);
    }
    __floattisf(puVar7,uVar8);
    uVar8 = CONCAT44(uVar16,uVar16);
  }
  __gnu_f2h_ieee(uVar8);
  return puVar7;
}

