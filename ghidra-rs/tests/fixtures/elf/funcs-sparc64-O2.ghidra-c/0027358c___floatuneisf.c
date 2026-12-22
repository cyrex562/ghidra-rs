
/* WARNING: Removing unreachable block (ram,0x00273688) */
/* WARNING: Removing unreachable block (ram,0x002738d4) */
/* WARNING: Removing unreachable block (ram,0x0027358c) */
/* WARNING: Removing unreachable block (ram,0x0027378c) */
/* WARNING: Removing unreachable block (ram,0x0027373c) */
/* WARNING: Removing unreachable block (ram,0x002735cc) */

int * __floatuneisf(int *param_1,ulonglong param_2)

{
  int iVar1;
  int *piVar2;
  char cVar4;
  ulonglong uVar3;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  longlong lVar8;
  uint uVar9;
  ulonglong uVar10;
  double dVar11;
  undefined4 local_res7df;
  undefined4 uStackX_7e3;
  undefined1 local_res7e7 [700];
  
  if (param_2 == 0) {
    uVar10 = 1;
  }
  else {
    cVar4 = '\x10';
    if ((int)((param_2 + 7 & 0x1fff8) >> 3) != 1) {
      cVar4 = '\0';
      __clzdi2();
    }
    uVar7 = 1L << (0x10U - cVar4 & 0x1f) & 0xffffffff0001ffff;
    uVar10 = 0x10;
    if ((uint)uVar7 < 0x10) {
      uVar10 = uVar7;
    }
  }
  uVar6 = (((param_2 & 0xfff8) >> 3) + (ulonglong)((param_2 & 7) != 0) + uVar10) - 1 & -uVar10;
  uVar7 = uVar6 & 0xffff;
  uVar10 = uVar7 >> 2;
  if (uVar10 < 2) {
    if (uVar10 == 0) {
      fzeros();
      return param_1;
    }
    if (uVar10 == 1) {
      *(int *)((ulonglong)local_res7e7 | 4) = *param_1;
      return (int *)&_LCPI306_0;
    }
  }
  else {
    if (uVar10 == 2) {
      return *(int **)param_1;
    }
    if (uVar10 == 3) {
      uVar9 = param_1[1];
      __floatuntisf(*param_1,*(undefined8 *)(param_1 + 1));
      return (int *)((ulonglong)uVar9 << 0x20);
    }
    if (uVar10 == 4) {
      uVar9 = param_1[3];
      __floatuntisf(*(undefined8 *)param_1,*(undefined8 *)(param_1 + 2));
      return (int *)(ulonglong)uVar9;
    }
  }
  if ((uVar6 & 0xffff) == 0) {
    lVar8 = 0;
  }
  else {
    lVar8 = 0;
    piVar2 = param_1;
    do {
      uVar10 = uVar10 - 1;
      iVar1 = *piVar2;
      uVar3 = 0x20;
      if (iVar1 != 0) {
        uVar3 = 0;
        __clzdi2();
      }
      lVar8 = lVar8 + (uVar3 & 0xffffffff);
    } while ((iVar1 == 0) && (piVar2 = piVar2 + 1, uVar10 != 0));
  }
  uVar3 = uVar7 * 8 - lVar8;
  uVar10 = uVar3 - 0x1a;
  if (uVar3 < uVar10) {
    uVar10 = 0;
  }
  uVar3 = uVar10 >> 5;
  if (uVar3 != 0) {
    lVar8 = uVar3 << 2;
    piVar2 = (int *)(uVar7 + (longlong)param_1);
    do {
      piVar2 = piVar2 + -1;
      if (*piVar2 != 0) {
        uVar9 = 1;
        goto LAB_00273840;
      }
      lVar8 = lVar8 + -4;
    } while (lVar8 != 0);
  }
  uVar9 = (uint)((*(uint *)((longlong)param_1 + (uVar3 ^ 0xffffffffffffffff) * 4 + uVar7) &
                 ~(uint)(-1L << ((byte)uVar10 & 0x1f))) != 0);
LAB_00273840:
  if ((uVar6 & 0xffff) == 0) {
    param_1 = (int *)0x1;
  }
  lVar8 = uVar7 - (uVar10 >> 3);
  uVar5 = (uint)(((ulonglong)*(byte *)((longlong)param_1 + lVar8 + -4) << 0x18 |
                  (ulonglong)*(byte *)((longlong)param_1 + lVar8 + -3) << 0x10 |
                 (ulonglong)*(ushort *)((longlong)param_1 + lVar8 + -2)) >> ((byte)uVar10 & 7));
  if ((uVar10 & 7) == 7) {
    uVar5 = (uint)*(byte *)((longlong)param_1 + lVar8 + -5) * 0x2000000 + uVar5;
  }
  *(uint *)((ulonglong)&local_res7df | 4) = uVar5 & 0x3ffffff | uVar9;
  local_res7df = 0x43300000;
  dVar11 = (double)CONCAT44(0x43300000,uStackX_7e3) - 4503599627370496.0;
  FUN_00260bec(CONCAT44((int)((ulonglong)dVar11 >> 0x20),(float)dVar11));
  return (int *)&_LCPI306_0;
}

