
void FUN_140009c5c(ulonglong *param_1,ulonglong *param_2,uint param_3)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  ushort uVar4;
  int iVar5;
  bool bVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ushort uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  
  uVar7 = *param_2;
  if (((~(uint)param_2[1] & 0x7fff) == 0 && uVar7 != 0x8000000000000000) ||
     (uVar10 = (ulonglong)((uint)param_2[1] & 0x7fff),
     0x7fff < uVar10 || CARRY8(uVar10 - 0x8000,(ulonglong)(0x7fffffffffffffff < uVar7)))) {
    uVar7 = *param_2;
    param_1[1] = param_2[1];
    *param_1 = uVar7;
    return;
  }
  uVar9 = (ushort)param_2[1];
  uVar11 = (ulonglong)uVar9;
  uVar10 = uVar7 >> 0x3f | (uVar11 & 0x7fff) << 1;
  iVar2 = (int)LZCOUNT(uVar10);
  if (uVar10 == 0) {
    iVar2 = (int)LZCOUNT(uVar7 << 1) + 0x40;
  }
  uVar4 = uVar9 & 0x8000;
  uVar1 = 0x40 - iVar2;
  if ((uVar9 & 0x7fff) != 0) {
    uVar1 = uVar9 & 0x7fff;
  }
  if ((int)param_3 < 0) {
    if (param_3 + uVar1 == 0 || (int)(param_3 + uVar1) < 0 != SCARRY4(param_3,uVar1)) {
      if ((int)param_3 < (int)(-0x40 - uVar1)) {
        *param_1 = 0;
        *(ushort *)(param_1 + 1) = uVar4;
        return;
      }
      uVar10 = (uVar11 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar11 & 0x5555555555555555 | 0x10000) << 1;
      uVar10 = (uVar10 & 0xcccccccccccccccc) >> 2 | (uVar10 & 0x3333333333333333) << 2;
      uVar10 = (uVar10 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar10 & 0xf0f0f0f0f0f0f0f) << 4;
      uVar11 = (uVar7 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar7 & 0x5555555555555555) << 1;
      uVar11 = (uVar11 & 0xcccccccccccccccc) >> 2 | (uVar11 & 0x3333333333333333) << 2;
      uVar11 = (uVar11 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar11 & 0xf0f0f0f0f0f0f0f) << 4;
      uVar11 = (uVar11 & 0xff00ff00ff00ff00) >> 8 | (uVar11 & 0xff00ff00ff00ff) << 8;
      uVar11 = (uVar11 & 0xffff0000ffff0000) >> 0x10 | (uVar11 & 0xffff0000ffff) << 0x10;
      iVar5 = (1 - param_3) - uVar1;
      iVar2 = -param_3;
      if (iVar5 <= (int)-param_3) {
        iVar2 = iVar5;
      }
      uVar1 = iVar2 + 0x7f;
      uVar3 = (uint)LZCOUNT(uVar11 >> 0x20 | uVar11 << 0x20);
      if (uVar7 == 0) {
        uVar3 = (uint)LZCOUNT(((uVar10 & 0xff00ff00ff00ff) >> 8 |
                              ((uVar10 & 0xff00ff00ff00ff00) >> 8 | (uVar10 & 0xff000000ff) << 8) <<
                              0x10) << 0x20) | 0x40;
      }
      uVar10 = 0;
      if ((uVar1 & 0x40) == 0) {
        uVar10 = uVar7 >> ((ulonglong)uVar1 & 0x3f);
      }
      *param_1 = (uVar10 + 1 >> 1 | (ulonglong)(0xfffffffffffffffe < uVar10) << 0x3f) &
                 ((ulonglong)((uVar1 & 0x7f) == uVar3) ^ 0xffffffffffffffff);
      *(ushort *)(param_1 + 1) = uVar4;
      return;
    }
  }
  else {
    if ((int)(0x7ffe - uVar1) < (int)param_3) {
      uVar7 = 0x8000000000000000;
      uVar9 = uVar9 | 0x7fff;
      goto LAB_140009e00;
    }
    if ((int)(uVar1 + param_3) < 1) {
      uVar8 = uVar7 << ((ulonglong)param_3 & 0x3f);
      bVar6 = (param_3 & 0x40) == 0;
      uVar10 = uVar8;
      if (bVar6) {
        uVar10 = uVar11 << ((ulonglong)param_3 & 0x3f) |
                 (uVar7 >> 1) >> ((ulonglong)~param_3 & 0x3f);
      }
      uVar7 = 0;
      if (bVar6) {
        uVar7 = uVar8;
      }
      uVar9 = (ushort)uVar10 | uVar4;
      goto LAB_140009e00;
    }
    if ((int)uVar1 < 1) {
      uVar9 = (ushort)(uVar1 + param_3) | uVar4;
      uVar10 = uVar7 << ((ulonglong)(1 - uVar1) & 0x3f);
      uVar7 = 0;
      if ((1 - uVar1 & 0x40) == 0) {
        uVar7 = uVar10;
      }
      goto LAB_140009e00;
    }
  }
  uVar9 = uVar9 + (short)param_3;
LAB_140009e00:
  *param_1 = uVar7;
  *(ushort *)(param_1 + 1) = uVar9;
  return;
}

