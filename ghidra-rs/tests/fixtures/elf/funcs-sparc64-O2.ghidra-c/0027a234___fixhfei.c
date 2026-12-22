
/* WARNING: Removing unreachable block (ram,0x0027a340) */
/* WARNING: Removing unreachable block (ram,0x0027a36c) */
/* WARNING: Removing unreachable block (ram,0x0027a3a0) */
/* WARNING: Removing unreachable block (ram,0x0027a3ec) */
/* WARNING: Removing unreachable block (ram,0x0027a49c) */
/* WARNING: Removing unreachable block (ram,0x0027a234) */
/* WARNING: Removing unreachable block (ram,0x0027a490) */
/* WARNING: Removing unreachable block (ram,0x0027a304) */
/* WARNING: Removing unreachable block (ram,0x0027a394) */
/* WARNING: Removing unreachable block (ram,0x0027a360) */
/* WARNING: Removing unreachable block (ram,0x0027a264) */

int * __fixhfei(undefined8 param_1,int *param_2,ulonglong param_3,ulonglong param_4)

{
  int iVar1;
  longlong lVar2;
  longlong lVar3;
  char cVar5;
  ulonglong uVar4;
  longlong lVar6;
  int iVar7;
  ulonglong uVar8;
  byte bVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  float fVar13;
  
  iVar7 = (int)param_1;
  fVar13 = (float)((ulonglong)param_1 >> 0x20);
  uVar8 = param_3;
  if (param_3 == 0) {
    uVar10 = 1;
  }
  else {
    cVar5 = '\x10';
    if ((int)((param_3 + 7 & 0x1fff8) >> 3) != 1) {
      cVar5 = '\0';
      __clzdi2();
    }
    uVar11 = 1L << (0x10U - cVar5 & 0x1f) & 0xffffffff0001ffff;
    uVar10 = 0x10;
    if ((uint)uVar11 < 0x10) {
      uVar10 = uVar11;
    }
  }
  uVar11 = (((param_3 & 0xfff8) >> 3) + (ulonglong)((param_3 & 7) != 0) + uVar10) - 1 & -uVar10;
  uVar10 = uVar11 & 0xffff;
  uVar12 = uVar10 >> 2;
  if (uVar12 < 2) {
    if (uVar12 == 0) {
      return param_2;
    }
    if (uVar12 == 1) {
      __gnu_h2f_ieee(param_4 & 0xffffffff);
      *param_2 = (int)fVar13;
      return param_2;
    }
  }
  else {
    if (uVar12 == 4) {
      param_4 = param_4 & 0xffffffff;
      __gnu_h2f_ieee();
      __fixsfti(fVar13);
      *param_2 = (int)(param_4 >> 0x20);
      param_2[1] = (int)param_4;
      param_2[2] = (int)(uVar8 >> 0x20);
      param_2[3] = (int)uVar8;
      return param_2;
    }
    if (uVar12 == 3) {
      iVar7 = (int)param_4;
      __gnu_h2f_ieee();
      __fixsfti(fVar13);
      *param_2 = iVar7;
      param_2[1] = (int)(uVar8 >> 0x20);
      param_2[2] = (int)uVar8;
      return param_2;
    }
    if (uVar12 == 2) {
      __gnu_h2f_ieee(param_4 & 0xffffffff);
      *param_2 = (int)fVar13;
      param_2[1] = iVar7;
      return param_2;
    }
  }
  uVar8 = (param_4 & 0xffffffff) >> 10;
  if (((uint)uVar8 & 0x1f) != 0x1f) {
    if ((uVar8 & 0x1f) != 0) {
      uVar4 = param_4 & 0xffffffffffff83ff | 0x3800;
      lVar3 = (uVar8 & 0x1f) - 0xe;
      goto LAB_0027a460;
    }
    if ((param_4 & 0x3ff) != 0) {
      lVar3 = 0;
      __clzdi2();
      uVar8 = 0;
      if (((uint)lVar3 & 0xf) < 9) {
        uVar8 = param_4 << ((char)lVar3 + 1U & 0xf) & 0x3ff;
      }
      lVar3 = -0xe - lVar3;
      uVar4 = param_4 & 0xffff8000 | uVar8 | 0x3800;
      goto LAB_0027a460;
    }
  }
  lVar3 = 0;
  uVar4 = param_4;
LAB_0027a460:
  lVar6 = 0xb;
  if (uVar10 * 8 == (longlong)(int)lVar3) {
    lVar6 = 0xc;
  }
  iVar7 = (int)(lVar3 - lVar6);
  lVar2 = 0;
  if (0 < iVar7) {
    FUN_00267348(uVar4);
    param_4 = uVar4;
    lVar2 = lVar3 - lVar6;
  }
  __gnu_h2f_ieee(param_4 & 0xffffffff);
  lVar3 = 0;
  iVar1 = (int)fVar13 >> 0xb;
  do {
    *(int *)((longlong)param_2 + lVar3) = iVar1;
    lVar3 = lVar3 + 4;
  } while ((uVar12 - 1) * 4 != lVar3);
  bVar9 = (byte)lVar2;
  param_2[uVar12 - 1] = (int)((longlong)iVar1 << (bVar9 & 0x1f));
  if ((uVar11 & 0xffff) == 0) {
    param_2 = (int *)0x1;
  }
  lVar3 = uVar10 - ((lVar2 + 0x13U & 0xffffffff) >> 3);
  uVar11 = (ulonglong)(uint)(int)fVar13 & 0xfff;
  uVar8 = uVar11 << (bVar9 & 0x1f) |
          (ulonglong)*(byte *)((longlong)param_2 + (uVar10 - 1)) & ~(-1L << (bVar9 & 0x1f));
  if (iVar7 < 5) {
    if (-1 < (int)(lVar2 << 0x1d) >> 0x1d) {
      uVar8 = ((ulonglong)*(byte *)((longlong)param_2 + lVar3) & -2L << (bVar9 + 3 & 7)) << 8 |
              uVar8;
    }
  }
  else {
    *(byte *)((longlong)param_2 + lVar3) =
         *(byte *)((longlong)param_2 + lVar3) & (byte)(-1L << (bVar9 & 3)) |
         (byte)(uVar11 >> (0xc - (bVar9 & 3) & 0x1f));
  }
  *(char *)((longlong)param_2 + (uVar10 - 2)) = (char)((uVar8 & 0xffffffff) >> 8);
  *(char *)((longlong)param_2 + (uVar10 - 1)) = (char)uVar8;
  return (int *)((uVar8 & 0xffffffff) >> 8);
}

