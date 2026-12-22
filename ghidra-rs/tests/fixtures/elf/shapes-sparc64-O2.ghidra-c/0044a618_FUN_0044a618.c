
/* WARNING: Removing unreachable block (ram,0x0044a768) */
/* WARNING: Removing unreachable block (ram,0x0044a8fc) */
/* WARNING: Removing unreachable block (ram,0x0044a7b4) */
/* WARNING: Removing unreachable block (ram,0x0044a618) */
/* WARNING: Removing unreachable block (ram,0x0044a838) */
/* WARNING: Removing unreachable block (ram,0x0044a774) */
/* WARNING: Removing unreachable block (ram,0x0044a678) */

ulonglong * FUN_0044a618(ulonglong *param_1,ulonglong *param_2,ulonglong param_3)

{
  ushort uVar1;
  bool bVar2;
  int iVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uint uVar7;
  longlong lVar6;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong local_res7ef;
  
  uVar9 = *param_2;
  uVar1 = *(ushort *)(param_2 + 1);
  uVar8 = (ulonglong)uVar1;
  local_res7ef = (ulonglong)*(byte *)((longlong)param_2 + 0xe);
  uVar10 = uVar9;
  __lexf2(uVar9,uVar8);
  if ((int)uVar10 == 0) {
    uVar10 = uVar8 & 0x7fff;
    bVar2 = uVar10 < 0x7fff;
    if (uVar10 == 0x7fff) {
      bVar2 = uVar9 < 0x8000000000000000;
    }
    if (bVar2) {
      uVar7 = (uint)param_3;
      if ((uVar1 & 0x7fff) == 0) {
        if ((uVar9 & 0x7fffffffffffffff) == 0 &&
            ((uVar8 << 1 & 0xffff) == 0 && -((longlong)uVar9 >> 0x3f) == 0)) {
          uVar10 = 0x50;
        }
        else {
          uVar5 = (uVar8 << 1 | -((longlong)uVar9 >> 0x3f)) << 0x30 |
                  (uVar9 & 0x7fffffffffffffff) >> 0xf;
          uVar4 = uVar5;
          __clzdi2();
          lVar6 = 0;
          __clzdi2();
          uVar10 = lVar6 + 0x40;
          if (uVar5 != 0) {
            uVar10 = uVar4;
          }
        }
        uVar10 = 0x10 - uVar10;
      }
      iVar3 = (int)uVar10;
      if (uVar7 < 0x80000000) {
        if (0x7ffe - iVar3 < (int)uVar7) {
          *param_1 = 0x8000000000000000;
          *(ushort *)(param_1 + 1) = uVar1 | 0x7fff;
          return param_1;
        }
        if ((int)(uVar10 + param_3) < 1) {
          __ashlti3(uVar8,uVar9,param_3 & 0xffffffff);
          *param_1 = uVar9;
          *(ushort *)(param_1 + 1) = (ushort)uVar8 | uVar1 & 0x8000;
          return param_1;
        }
        if (iVar3 < 1) {
          __ashlti3(0,uVar9,1 - uVar10 & 0xffffffff);
          *param_1 = uVar9;
          *(ushort *)(param_1 + 1) = (ushort)(uVar10 + param_3) | uVar1 & 0x8000;
          return param_1;
        }
      }
      else if (uVar7 + iVar3 == 0 || (int)uVar7 < -iVar3) {
        if ((int)uVar7 < -0x40 - iVar3) {
          *param_1 = 0;
          *(ushort *)(param_1 + 1) = uVar1 & 0x8000;
          return param_1;
        }
        lVar6 = 1 - (param_3 + uVar10);
        if ((int)-param_3 < (int)lVar6) {
          lVar6 = -param_3;
        }
        if (uVar9 == 0 && uVar8 == 0) {
          uVar7 = 0x50;
        }
        else {
          uVar7 = (byte)(&_LCPI121_0)[(uVar8 & -uVar8) * 0x218a392cd3d5dbf >> 0x3a] + 0x40;
          if (uVar9 != 0) {
            uVar7 = (uint)(byte)(&_LCPI121_0)[(uVar9 & -uVar9) * 0x218a392cd3d5dbf >> 0x3a];
          }
        }
        uVar10 = lVar6 - 1U & 0x7f;
        lVar6 = 0;
        __lshrti3(0,uVar9,uVar10);
        *param_1 = (uVar9 + 1 >> 1 | lVar6 + (ulonglong)(uVar9 + 1 == 0) << 0x3f) &
                   ~(ulonglong)((uint)uVar10 == (uVar7 & 0x7f));
        *(ushort *)(param_1 + 1) = uVar1 & 0x8000;
        return param_1;
      }
      *param_1 = uVar9;
      *(ushort *)(param_1 + 1) = uVar1 + (short)param_3;
      return param_1;
    }
  }
  param_1[1] = param_2[1];
  *param_1 = *param_2;
  return param_1;
}

