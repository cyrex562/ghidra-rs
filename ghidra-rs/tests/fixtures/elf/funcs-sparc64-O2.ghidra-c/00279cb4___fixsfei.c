
/* WARNING: Removing unreachable block (ram,0x00279e08) */
/* WARNING: Removing unreachable block (ram,0x00279f00) */
/* WARNING: Removing unreachable block (ram,0x00279cb4) */
/* WARNING: Removing unreachable block (ram,0x00279e64) */
/* WARNING: Removing unreachable block (ram,0x00279ddc) */
/* WARNING: Removing unreachable block (ram,0x00279ce8) */

int * __fixsfei(undefined8 param_1,undefined8 param_2,float param_3,int *param_4,ulonglong param_5)

{
  ulonglong uVar1;
  int *piVar2;
  longlong lVar3;
  longlong lVar4;
  float fVar5;
  ulonglong uVar6;
  uint uVar7;
  byte bVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  int iVar12;
  float fVar13;
  float local_res7ef;
  
  iVar12 = (int)param_1;
  fVar13 = (float)((ulonglong)param_1 >> 0x20);
  uVar11 = param_5;
  if (param_5 == 0) {
    piVar2 = param_4;
    uVar6 = 1;
  }
  else {
    lVar3 = ((param_5 + 7 & 0x1fff8) >> 3) - 1;
    piVar2 = (int *)0x10;
    if ((int)lVar3 != 0) {
      piVar2 = (int *)(lVar3 << 0x30);
      __clzdi2();
    }
    uVar9 = 1L << (0x10U - (char)piVar2 & 0x1f) & 0xffffffff0001ffff;
    uVar6 = 0x10;
    if ((uint)uVar9 < 0x10) {
      uVar6 = uVar9;
    }
  }
  uVar9 = (((param_5 & 0xfff8) >> 3) + (ulonglong)((param_5 & 7) != 0) + uVar6) - 1 & -uVar6;
  uVar6 = uVar9 & 0xffff;
  uVar10 = uVar6 >> 2;
  if (uVar10 < 2) {
    if (uVar10 == 0) {
      return param_4;
    }
    if (uVar10 == 1) {
      *param_4 = (int)param_3;
      return param_4;
    }
  }
  else {
    if (uVar10 == 4) {
      __fixsfti(param_3);
      *param_4 = (int)((ulonglong)piVar2 >> 0x20);
      param_4[1] = (int)piVar2;
      param_4[2] = (int)(uVar11 >> 0x20);
      param_4[3] = (int)uVar11;
      return param_4;
    }
    if (uVar10 == 3) {
      __fixsfti(param_3);
      *param_4 = (int)piVar2;
      param_4[1] = (int)(uVar11 >> 0x20);
      param_4[2] = (int)uVar11;
      return param_4;
    }
    if (uVar10 == 2) {
      *param_4 = (int)param_3;
      param_4[1] = iVar12;
      return param_4;
    }
  }
  uVar11 = (ulonglong)((uint)param_3 >> 0x17) & 0xff;
  iVar12 = (int)uVar11;
  local_res7ef = param_3;
  if (iVar12 != 0xff) {
    if (iVar12 != 0) {
      fVar5 = (float)((uint)param_3 & 0x807fffff | 0x3f000000);
      lVar3 = uVar11 - 0x7e;
      goto LAB_00279ecc;
    }
    if (((uint)param_3 & 0x7fffff) != 0) {
      lVar3 = 0;
      __clzdi2();
      uVar7 = 0;
      if (((uint)lVar3 & 0x1f) < 0x16) {
        uVar7 = (int)param_3 << ((char)lVar3 + 1U & 0x1f) & 0x7fffff;
      }
      lVar3 = -0x7e - lVar3;
      fVar5 = (float)((uint)param_3 & 0x80000000 | uVar7 | 0x3f000000);
      goto LAB_00279ecc;
    }
  }
  lVar3 = 0;
  fVar5 = param_3;
LAB_00279ecc:
  lVar4 = 0x18;
  if (uVar6 * 8 == (longlong)(int)lVar3) {
    lVar4 = 0x19;
  }
  iVar12 = (int)(lVar3 - lVar4);
  uVar11 = 0;
  if (0 < iVar12) {
    uVar11 = lVar3 - lVar4;
  }
  if (0 < iVar12) {
    FUN_00260bec(fVar5);
    param_3 = fVar13;
  }
  lVar3 = 0;
  uVar1 = (uVar11 & 0xffffffff) >> 5;
  iVar12 = (int)param_3 >> 0x18;
  do {
    *(int *)((longlong)param_4 + lVar3) = iVar12;
    lVar3 = lVar3 + 4;
  } while (uVar10 * 4 + uVar1 * -4 + -4 != lVar3);
  param_4[uVar10 + (uVar1 ^ 0xffffffffffffffff)] = (int)((longlong)iVar12 << ((byte)uVar11 & 0x1f));
  if (uVar1 != 0) {
    lVar3 = uVar1 * -4;
    do {
      *(undefined4 *)((longlong)param_4 + lVar3 + uVar10 * 4) = 0;
      lVar3 = lVar3 + 4;
    } while (lVar3 != 0);
  }
  if ((uVar9 & 0xffff) == 0) {
    param_4 = (int *)0x1;
  }
  param_4 = (int *)((longlong)param_4 + (uVar6 - ((uVar11 & 0xffffffff) >> 3)));
  bVar8 = (byte)uVar11 & 7;
  uVar7 = (uint)(((ulonglong)(uint)(int)param_3 & 0xffffffff01ffffff) << bVar8) |
          (uint)*(byte *)((longlong)param_4 + -1) & ~(uint)(-1L << bVar8);
  if ((uVar11 & 7) != 7) {
    uVar7 = (uint)(((ulonglong)*(byte *)(param_4 + -1) & -2L << bVar8) << 0x18) | uVar7;
  }
  *(char *)((longlong)param_4 + -1) = (char)uVar7;
  *(char *)((longlong)param_4 + -2) = (char)(uVar7 >> 8);
  *(char *)((longlong)param_4 + -3) = (char)(uVar7 >> 0x10);
  *(char *)(param_4 + -1) = (char)(uVar7 >> 0x18);
  return param_4;
}

