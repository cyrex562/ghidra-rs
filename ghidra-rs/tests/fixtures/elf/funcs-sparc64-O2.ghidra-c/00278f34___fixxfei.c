
/* WARNING: Removing unreachable block (ram,0x00279048) */
/* WARNING: Removing unreachable block (ram,0x00279080) */
/* WARNING: Removing unreachable block (ram,0x002790cc) */
/* WARNING: Removing unreachable block (ram,0x002791b0) */
/* WARNING: Removing unreachable block (ram,0x00278f34) */
/* WARNING: Removing unreachable block (ram,0x00279178) */
/* WARNING: Removing unreachable block (ram,0x00279008) */
/* WARNING: Removing unreachable block (ram,0x00279060) */
/* WARNING: Removing unreachable block (ram,0x00278f64) */

undefined4 *
__fixxfei(ulonglong local_res7ef,undefined4 *param_2,ulonglong param_3,ulonglong param_4,
         ulonglong param_5)

{
  int iVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
  longlong lVar5;
  longlong lVar6;
  char cVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  undefined4 *puVar11;
  byte bVar12;
  byte bVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ulonglong local_res7df;
  undefined2 local_res7e7;
  ushort local_res7f7;
  byte local_res7f9;
  
  if (param_3 == 0) {
    uVar9 = 1;
  }
  else {
    cVar7 = '\x10';
    if ((int)((param_3 + 7 & 0x1fff8) >> 3) != 1) {
      cVar7 = '\0';
      __clzdi2();
    }
    uVar14 = 1L << (0x10U - cVar7 & 0x1f) & 0xffffffff0001ffff;
    uVar9 = 0x10;
    if ((uint)uVar14 < 0x10) {
      uVar9 = uVar14;
    }
  }
  uVar15 = (((param_3 & 0xfff8) >> 3) + (ulonglong)((param_3 & 7) != 0) + uVar9) - 1 & -uVar9;
  uVar14 = uVar15 & 0xffff;
  uVar9 = uVar14 >> 2;
  if (uVar9 < 2) {
    if (uVar9 == 0) {
      return param_2;
    }
    if (uVar9 == 1) {
      __fixxfsi(param_4,param_5);
      *param_2 = (int)param_4;
      return param_2;
    }
  }
  else {
    if (uVar9 == 2) {
      __fixxfdi(param_4,param_5);
      *param_2 = (int)(param_4 >> 0x20);
      param_2[1] = (int)param_4;
      return param_2;
    }
    if (uVar9 == 3) {
      __fixxfti();
      *param_2 = (int)param_4;
      param_2[1] = (int)(param_5 >> 0x20);
      param_2[2] = (int)param_5;
      return param_2;
    }
    if (uVar9 == 4) {
      __fixxfti();
      *param_2 = (int)(param_4 >> 0x20);
      param_2[1] = (int)param_4;
      param_2[2] = (int)(param_5 >> 0x20);
      param_2[3] = (int)param_5;
      return param_2;
    }
  }
  uVar2 = param_4;
  if (((uint)param_5 & 0x7fff) != 0x7fff) {
    if ((param_5 & 0x7fff) != 0) {
      lVar3 = (param_5 & 0xffffffff00007fff) + 0xffffc002;
      uVar4 = param_5 & 0xffff8000 | 0x3ffe;
      goto LAB_00279140;
    }
    if (param_4 != 0) {
      __clzdi2();
      lVar3 = 0xffffc003 - uVar2;
      uVar2 = param_4 << ((byte)uVar2 & 0x3f);
      uVar4 = param_5 & 0xffff8000 | 0x3ffe;
      goto LAB_00279140;
    }
    uVar2 = 0;
  }
  lVar3 = 0;
  uVar4 = param_5;
LAB_00279140:
  uVar8 = 0x40;
  if (uVar14 * 8 == (longlong)(int)lVar3) {
    uVar8 = 0x41;
  }
  iVar1 = (int)(lVar3 - uVar8);
  uVar10 = 0;
  if (0 < iVar1) {
    uVar10 = lVar3 - uVar8;
  }
  if (0 < iVar1) {
    local_res7e7 = (undefined2)uVar4;
    local_res7df = uVar2;
    FUN_00247778(&local_res7ef,&local_res7df);
    param_5 = (ulonglong)local_res7f7;
    uVar8 = (ulonglong)local_res7f9;
    param_4 = local_res7ef;
  }
  __fixxfti(param_4,param_5,uVar8);
  lVar3 = -(param_4 & 1);
  uVar2 = (uVar10 & 0xffffffff) >> 5;
  lVar5 = uVar9 + (uVar2 ^ 0xffffffffffffffff);
  if (lVar5 != 0) {
    lVar6 = uVar9 * 4 + uVar2 * -4 + -4;
    puVar11 = param_2;
    do {
      *puVar11 = (int)lVar3;
      lVar6 = lVar6 + -4;
      puVar11 = puVar11 + 1;
    } while (lVar6 != 0);
  }
  param_2[lVar5] = (int)(lVar3 << ((byte)uVar10 & 0x1f));
  if (uVar2 != 0) {
    lVar3 = uVar2 * -4;
    do {
      *(undefined4 *)((longlong)param_2 + lVar3 + uVar9 * 4) = 0;
      lVar3 = lVar3 + 4;
    } while (lVar3 != 0);
  }
  if ((uVar15 & 0xffff) == 0) {
    param_2 = (undefined4 *)0x1;
  }
  param_2 = (undefined4 *)((longlong)param_2 + (uVar14 - ((uVar10 & 0xffffffff) >> 3)));
  bVar13 = (byte)uVar10 & 7;
  bVar12 = (byte)((param_4 & 1) << bVar13) | (byte)((param_5 >> 1) >> (bVar13 ^ 0x3f));
  lVar3 = param_5 << bVar13;
  if ((uVar10 & 7) != 7) {
    bVar12 = *(byte *)((longlong)param_2 + -9) & (byte)(-2L << bVar13) | bVar12;
  }
  *(byte *)((longlong)param_2 + -9) = bVar12;
  *(char *)(param_2 + -2) = (char)((ulonglong)lVar3 >> 0x38);
  *(char *)((longlong)param_2 + -7) = (char)((ulonglong)lVar3 >> 0x30);
  *(char *)((longlong)param_2 + -6) = (char)((ulonglong)lVar3 >> 0x28);
  *(char *)((longlong)param_2 + -5) = (char)((ulonglong)lVar3 >> 0x20);
  *(char *)(param_2 + -1) = (char)((ulonglong)lVar3 >> 0x18);
  *(char *)((longlong)param_2 + -3) = (char)((ulonglong)lVar3 >> 0x10);
  *(char *)((longlong)param_2 + -2) = (char)((ulonglong)lVar3 >> 8);
  *(byte *)((longlong)param_2 + -1) =
       (byte)lVar3 | *(byte *)((longlong)param_2 + -1) & ~(byte)(-1L << bVar13);
  return param_2;
}

