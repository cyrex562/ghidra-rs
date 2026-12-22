
/* WARNING: Removing unreachable block (ram,0x0047b704) */
/* WARNING: Removing unreachable block (ram,0x0047b750) */
/* WARNING: Removing unreachable block (ram,0x0047b7e0) */
/* WARNING: Removing unreachable block (ram,0x0047b82c) */
/* WARNING: Removing unreachable block (ram,0x0047b928) */
/* WARNING: Removing unreachable block (ram,0x0047b5e4) */
/* WARNING: Removing unreachable block (ram,0x0047b910) */
/* WARNING: Removing unreachable block (ram,0x0047b7ec) */
/* WARNING: Removing unreachable block (ram,0x0047b6cc) */
/* WARNING: Removing unreachable block (ram,0x0047b720) */
/* WARNING: Removing unreachable block (ram,0x0047b61c) */

byte * __fixtfei(byte *local_res7ef,undefined8 param_2,undefined8 param_3,byte *param_4,
                ulonglong param_5,byte *param_6,ulonglong param_7)

{
  byte bVar1;
  byte bVar2;
  byte *pbVar3;
  byte *pbVar4;
  undefined8 *puVar5;
  ulonglong uVar6;
  longlong lVar7;
  longlong lVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  int iVar16;
  byte *local_res7bf [2];
  byte *local_res7cf [2];
  byte *local_res7df;
  ulonglong local_res7e7;
  
  uVar6 = param_7;
  if (param_7 == 0) {
    pbVar4 = param_6;
    uVar9 = 1;
  }
  else {
    lVar7 = ((param_7 + 7 & 0x1fff8) >> 3) - 1;
    pbVar4 = (byte *)0x10;
    if ((int)lVar7 != 0) {
      pbVar4 = (byte *)(lVar7 << 0x30);
      __clzdi2();
    }
    uVar14 = 1L << (0x10U - (char)pbVar4 & 0x1f) & 0xffffffff0001ffff;
    uVar9 = 0x10;
    if ((uint)uVar14 < 0x10) {
      uVar9 = uVar14;
    }
  }
  uVar14 = (((param_7 & 0xfff8) >> 3) + (ulonglong)((param_7 & 7) != 0) + uVar9) - 1 & -uVar9;
  uVar9 = uVar14 & 0xffff;
  uVar10 = uVar9 >> 2;
  if (uVar10 < 2) {
    if (uVar10 == 0) {
      return param_6;
    }
    if (uVar10 == 1) {
      iVar16 = (int)&local_res7df;
      local_res7df = param_4;
      local_res7e7 = param_5;
      _Qp_qtoi();
      *(int *)param_6 = iVar16;
      return param_6;
    }
  }
  else {
    if (uVar10 == 4) {
      __fixtfti(param_4,param_5);
      *(int *)param_6 = (int)((ulonglong)pbVar4 >> 0x20);
      *(int *)(param_6 + 4) = (int)pbVar4;
      *(int *)(param_6 + 8) = (int)(uVar6 >> 0x20);
      *(int *)(param_6 + 0xc) = (int)uVar6;
      return param_6;
    }
    if (uVar10 == 3) {
      __fixtfti(param_4,param_5);
      *(int *)param_6 = (int)pbVar4;
      *(int *)(param_6 + 4) = (int)(uVar6 >> 0x20);
      *(int *)(param_6 + 8) = (int)uVar6;
      return param_6;
    }
    if (uVar10 == 2) {
      puVar5 = &local_res7ef;
      local_res7ef = param_4;
      _Qp_qtox();
      *(int *)param_6 = (int)((ulonglong)puVar5 >> 0x20);
      *(int *)(param_6 + 4) = (int)puVar5;
      return param_6;
    }
  }
  *(ulonglong *)((ulonglong)local_res7cf | 8) = param_5;
  uVar12 = *(ulonglong *)((ulonglong)local_res7cf | 8);
  local_res7cf[0] = param_4;
  if (((ushort)((ulonglong)param_4 >> 0x30) & 0x7fff) != 0x7fff) {
    if (((ulonglong)param_4 & 0x7fff000000000000) != 0) {
      pbVar3 = (byte *)((ulonglong)param_4 & 0x8000ffffffffffff | 0x3ffe000000000000);
      lVar7 = ((ulonglong)param_4 >> 0x30 & 0xffffffff00007fff) + 0xffffc002;
      goto LAB_0047b8cc;
    }
    if (uVar12 != 0 || ((ulonglong)param_4 & 0xffffffffffff) != 0) {
      uVar15 = (longlong)param_4 << 0x10 | uVar12 >> 0x30;
      uVar6 = uVar15;
      __clzdi2();
      lVar7 = uVar12 << 0x10;
      __clzdi2();
      uVar11 = lVar7 + 0x40;
      if (uVar15 != 0) {
        uVar11 = uVar6;
      }
      pbVar4 = param_4;
      __ashlti3(param_4,uVar12,uVar11 + 1 & 0x7f);
      uVar13 = 0;
      uVar15 = 0;
      if (((uint)uVar11 & 0x7f) < 0x6f) {
        uVar13 = (ulonglong)pbVar4 & 0xffffffffffff;
        uVar15 = uVar12;
      }
      lVar7 = 0xffffc002 - uVar11;
      uVar6 = uVar12;
      uVar12 = uVar15;
      pbVar3 = (byte *)((ulonglong)param_4 & 0x8000000000000000 | uVar13 | 0x3ffe000000000000);
      goto LAB_0047b8cc;
    }
  }
  lVar7 = 0;
  pbVar3 = param_4;
LAB_0047b8cc:
  lVar8 = 0x71;
  if (uVar9 * 8 == (longlong)(int)lVar7) {
    lVar8 = 0x72;
  }
  iVar16 = (int)(lVar7 - lVar8);
  uVar11 = 0;
  if (0 < iVar16) {
    uVar11 = lVar7 - lVar8;
  }
  if (0 < iVar16) {
    *(ulonglong *)((ulonglong)local_res7bf | 8) = uVar12;
    param_5 = *(ulonglong *)((ulonglong)local_res7bf | 8);
    local_res7bf[0] = pbVar3;
    FUN_004461d4(pbVar3,param_5);
    param_4 = pbVar3;
  }
  __fixtfti(param_4,param_5);
  uVar12 = (uVar11 & 0xffffffff) >> 5;
  lVar7 = uVar10 + (uVar12 ^ 0xffffffffffffffff);
  if (lVar7 != 0) {
    lVar8 = uVar10 * 4 + uVar12 * -4 + -4;
    pbVar3 = param_6;
    do {
      *(int *)pbVar3 = (int)((longlong)pbVar4 >> 0x31);
      lVar8 = lVar8 + -4;
      pbVar3 = pbVar3 + 4;
    } while (lVar8 != 0);
  }
  *(int *)(param_6 + lVar7 * 4) = (int)(((longlong)pbVar4 >> 0x31) << ((byte)uVar11 & 0x1f));
  if (uVar12 != 0) {
    lVar7 = uVar12 * -4;
    do {
      pbVar3 = param_6 + lVar7 + uVar10 * 4;
      pbVar3[0] = 0;
      pbVar3[1] = 0;
      pbVar3[2] = 0;
      pbVar3[3] = 0;
      lVar7 = lVar7 + 4;
    } while (lVar7 != 0);
  }
  if ((uVar14 & 0xffff) == 0) {
    param_6 = (byte *)0x1;
  }
  uVar14 = (uVar11 & 7) + 0x79 >> 3;
  param_6 = param_6 + (uVar9 - (((uVar11 & 0xffffffff) >> 3) + uVar14));
  pbVar3 = param_6 + uVar14;
  bVar1 = pbVar3[-1];
  bVar2 = (byte)(uVar11 & 7);
  uVar9 = ((ulonglong)pbVar4 & 0x3ffffffffffff) << bVar2 | (uVar6 >> 1) >> (bVar2 ^ 0x3f);
  lVar7 = uVar6 << bVar2;
  iVar16 = (int)(uVar11 & 7);
  if (iVar16 != 6) {
    if (iVar16 == 7) {
      *param_6 = *param_6 & 0xfe | (byte)(((ulonglong)pbVar4 & 0x2000000000000) >> 0x31);
    }
    else {
      uVar9 = ((ulonglong)*param_6 & -2L << ((byte)uVar11 + 1 & 7)) << 0x30 | uVar9;
    }
  }
  pbVar3[-0xf] = (byte)(uVar9 >> 0x30);
  pbVar3[-0xe] = (byte)(uVar9 >> 0x28);
  pbVar3[-0xd] = (byte)(uVar9 >> 0x20);
  pbVar3[-0xc] = (byte)(uVar9 >> 0x18);
  pbVar3[-0xb] = (byte)(uVar9 >> 0x10);
  pbVar3[-10] = (byte)(uVar9 >> 8);
  pbVar3[-9] = (byte)uVar9;
  pbVar3[-8] = (byte)((ulonglong)lVar7 >> 0x38);
  pbVar3[-7] = (byte)((ulonglong)lVar7 >> 0x30);
  pbVar3[-6] = (byte)((ulonglong)lVar7 >> 0x28);
  pbVar3[-5] = (byte)((ulonglong)lVar7 >> 0x20);
  pbVar3[-4] = (byte)((ulonglong)lVar7 >> 0x18);
  pbVar3[-3] = (byte)((ulonglong)lVar7 >> 0x10);
  pbVar3[-2] = (byte)((ulonglong)lVar7 >> 8);
  pbVar3[-1] = (byte)lVar7 | bVar1 & ~(byte)(-1L << bVar2);
  return pbVar3;
}

