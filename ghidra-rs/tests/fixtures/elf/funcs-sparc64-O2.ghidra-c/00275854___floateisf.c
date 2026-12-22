
/* WARNING: Removing unreachable block (ram,0x00275940) */
/* WARNING: Removing unreachable block (ram,0x00275b40) */
/* WARNING: Removing unreachable block (ram,0x00275854) */
/* WARNING: Removing unreachable block (ram,0x00275a08) */
/* WARNING: Removing unreachable block (ram,0x002759b0) */
/* WARNING: Removing unreachable block (ram,0x00275884) */

uint * __floateisf(uint *param_1,ulonglong param_2)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  byte bVar4;
  longlong lVar5;
  char cVar7;
  ulonglong uVar6;
  uint *puVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  longlong lVar12;
  ulonglong uVar13;
  int local_res7ef;
  
  if (param_2 == 0) {
    uVar9 = 1;
  }
  else {
    cVar7 = '\x10';
    if ((int)((param_2 + 7 & 0x1fff8) >> 3) != 1) {
      cVar7 = '\0';
      __clzdi2();
    }
    uVar10 = 1L << (0x10U - cVar7 & 0x1f) & 0xffffffff0001ffff;
    uVar9 = 0x10;
    if ((uint)uVar10 < 0x10) {
      uVar9 = uVar10;
    }
  }
  uVar10 = (((param_2 & 0xfff8) >> 3) + (ulonglong)((param_2 & 7) != 0) + uVar9) - 1 & -uVar9;
  uVar9 = uVar10 & 0xffff;
  uVar11 = uVar9 >> 2;
  if (uVar11 < 2) {
    if (uVar11 == 0) {
      fzeros();
      return param_1;
    }
    if (uVar11 == 1) {
      return (uint *)(ulonglong)*param_1;
    }
  }
  else {
    if (uVar11 == 2) {
      return *(uint **)param_1;
    }
    if (uVar11 == 3) {
      uVar1 = param_1[1];
      __floattisf((longlong)(int)*param_1,*(undefined8 *)(param_1 + 1));
      return (uint *)((ulonglong)uVar1 << 0x20);
    }
    if (uVar11 == 4) {
      uVar1 = param_1[3];
      __floattisf(*(undefined8 *)param_1,*(undefined8 *)(param_1 + 2));
      return (uint *)(ulonglong)uVar1;
    }
  }
  if ((uVar10 & 0xffff) == 0) {
    lVar12 = 0;
  }
  else {
    uVar1 = *param_1;
    lVar12 = 0;
    lVar5 = uVar11 - 1;
    puVar8 = param_1;
    do {
      uVar2 = *puVar8;
      uVar6 = 0x20;
      if (uVar2 != (int)uVar1 >> 0x1f) {
        uVar6 = 0;
        __clzdi2();
      }
      lVar12 = lVar12 + (uVar6 & 0xffffffff);
      if (uVar2 != (int)uVar1 >> 0x1f) break;
      puVar8 = puVar8 + 1;
      bVar3 = lVar5 != 0;
      lVar5 = lVar5 + -1;
    } while (bVar3);
  }
  uVar13 = (uVar9 << 3 | 1) - lVar12;
  uVar6 = uVar13 - 0x1b;
  if (uVar13 < uVar6) {
    uVar6 = 0;
  }
  uVar13 = uVar6 >> 5;
  bVar4 = (byte)uVar6;
  if (uVar13 != 0) {
    lVar12 = uVar13 << 2;
    puVar8 = param_1 + uVar11;
    do {
      puVar8 = puVar8 + -1;
      if (*puVar8 != 0) {
        uVar11 = 1;
        goto LAB_00275ac0;
      }
      lVar12 = lVar12 + -4;
    } while (lVar12 != 0);
  }
  uVar11 = (ulonglong)((param_1[(uVar11 - 1) - uVar13] & ~(uint)(-1L << (bVar4 & 0x1f))) != 0);
LAB_00275ac0:
  if ((uVar10 & 0xffff) == 0) {
    param_1 = (uint *)0x1;
  }
  lVar12 = uVar9 - (uVar6 >> 3);
  uVar9 = ((ulonglong)*(byte *)((longlong)param_1 + lVar12 + -4) << 0x18 |
           (ulonglong)*(byte *)((longlong)param_1 + lVar12 + -3) << 0x10 |
          (ulonglong)*(ushort *)((longlong)param_1 + lVar12 + -2)) >> (bVar4 & 7);
  if (5 < ((uint)uVar6 & 7)) {
    uVar9 = (ulonglong)*(byte *)((longlong)param_1 + lVar12 + -5) << (0x1b - (bVar4 + 3 & 7) & 0x1f)
            | uVar9;
  }
  local_res7ef = (int)((uVar9 | uVar11) << 5) >> 5;
  puVar8 = (uint *)(longlong)local_res7ef;
  FUN_00260bec(CONCAT44(local_res7ef,(float)local_res7ef));
  return puVar8;
}

