
/* WARNING: Removing unreachable block (ram,0x00276ea8) */
/* WARNING: Removing unreachable block (ram,0x00276e50) */
/* WARNING: Removing unreachable block (ram,0x00276fa8) */
/* WARNING: Removing unreachable block (ram,0x00276d7c) */
/* WARNING: Removing unreachable block (ram,0x00276f64) */
/* WARNING: Removing unreachable block (ram,0x00276ec8) */
/* WARNING: Removing unreachable block (ram,0x00276e90) */
/* WARNING: Removing unreachable block (ram,0x00276dac) */

byte * __fixunsxfei(ulonglong local_res7ef,byte *param_2,ulonglong param_3,ulonglong param_4,
                   ulonglong param_5)

{
  byte bVar1;
  ulonglong uVar2;
  uint uVar3;
  char cVar4;
  byte bVar5;
  byte *pbVar6;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong local_res7df;
  ushort local_res7e7;
  ushort local_res7f7;
  
  if (param_3 == 0) {
    uVar2 = 1;
  }
  else {
    cVar4 = '\x10';
    if ((int)((param_3 + 7 & 0x1fff8) >> 3) != 1) {
      cVar4 = '\0';
      __clzdi2();
    }
    uVar8 = 1L << (0x10U - cVar4 & 0x1f) & 0xffffffff0001ffff;
    uVar2 = 0x10;
    if ((uint)uVar8 < 0x10) {
      uVar2 = uVar8;
    }
  }
  uVar9 = (((param_3 & 0xfff8) >> 3) + (ulonglong)((param_3 & 7) != 0) + uVar2) - 1 & -uVar2;
  uVar8 = uVar9 & 0xffff;
  uVar2 = uVar8 >> 2;
  if (uVar2 < 2) {
    if (uVar2 == 0) {
      return param_2;
    }
    if (uVar2 == 1) {
      __fixunsxfsi(param_4,param_5);
      *(int *)param_2 = (int)param_4;
      return param_2;
    }
  }
  else {
    if (uVar2 == 2) {
      __fixunsxfdi(param_4,param_5);
      *(int *)param_2 = (int)(param_4 >> 0x20);
      *(int *)(param_2 + 4) = (int)param_4;
      return param_2;
    }
    if (uVar2 == 3) {
      __fixunsxfti();
      *(int *)param_2 = (int)param_4;
      *(int *)(param_2 + 4) = (int)(param_5 >> 0x20);
      *(int *)(param_2 + 8) = (int)param_5;
      return param_2;
    }
    if (uVar2 == 4) {
      __fixunsxfti();
      *(int *)param_2 = (int)(param_4 >> 0x20);
      *(int *)(param_2 + 4) = (int)param_4;
      *(int *)(param_2 + 8) = (int)(param_5 >> 0x20);
      *(int *)(param_2 + 0xc) = (int)param_5;
      return param_2;
    }
  }
  if (((int)param_5 - 1U & 0x7fff) < 0x7ffe) {
    uVar3 = (uint)(param_5 & 0xffffffff00007fff);
    uVar10 = 0x403e;
    if (0x403e < uVar3) {
      uVar10 = param_5 & 0xffffffff00007fff;
    }
    uVar2 = uVar10 + 0x7fffbfc2 & 0xffffffff7fffffff;
    bVar5 = (char)uVar10 + 2;
    if (0x403e < uVar3) {
      local_res7e7 = (ushort)param_5 & 0x8000 | 0x3ffe;
      local_res7df = param_4;
      FUN_00247778(&local_res7ef,&local_res7df,0x40);
      param_5 = (ulonglong)local_res7f7;
      param_4 = local_res7ef;
    }
  }
  else {
    uVar2 = 0;
    bVar5 = 0;
  }
  __fixunsxfdi(param_4,param_5);
  if ((uVar9 & 0xffff) == 0) {
    param_2 = (byte *)0x1;
  }
  else {
    uVar9 = 0;
    do {
      pbVar6 = param_2 + uVar9;
      pbVar6[0] = 0;
      pbVar6[1] = 0;
      pbVar6[2] = 0;
      pbVar6[3] = 0;
      uVar9 = uVar9 + 4;
    } while (uVar8 != uVar9);
  }
  uVar9 = uVar2 & 7;
  uVar10 = uVar9 + 0x47 >> 3;
  param_2 = param_2 + (uVar8 - (((uVar2 & 0xffffffff) >> 3) + uVar10));
  pbVar6 = param_2 + uVar10;
  bVar1 = pbVar6[-1];
  bVar5 = (byte)(-1L << (bVar5 & 7));
  if (uVar9 != 0) {
    *param_2 = *param_2 & bVar5 | (byte)(param_4 >> (-(sbyte)uVar9 & 0x3fU));
  }
  lVar7 = param_4 << (sbyte)uVar9;
  pbVar6[-2] = (byte)((ulonglong)lVar7 >> 8);
  pbVar6[-4] = (byte)((ulonglong)lVar7 >> 0x18);
  pbVar6[-8] = (byte)((ulonglong)lVar7 >> 0x38);
  pbVar6[-1] = (byte)lVar7 | bVar1 & ~bVar5;
  pbVar6[-3] = (byte)((ulonglong)lVar7 >> 0x10);
  pbVar6[-5] = (byte)((ulonglong)lVar7 >> 0x20);
  pbVar6[-6] = (byte)((ulonglong)lVar7 >> 0x28);
  pbVar6[-7] = (byte)((ulonglong)lVar7 >> 0x30);
  return pbVar6;
}

