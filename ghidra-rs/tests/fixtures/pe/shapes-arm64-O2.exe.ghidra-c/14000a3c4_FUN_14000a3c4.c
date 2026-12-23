
void FUN_14000a3c4(ulonglong *param_1,ulonglong *param_2,ulonglong param_3)

{
  ulonglong uVar1;
  uint uVar2;
  bool bVar3;
  int iVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  uint uVar9;
  ulonglong uVar10;
  
  uVar10 = *param_2;
  uVar1 = param_2[1];
  iVar4 = FUN_14001c208(uVar10,uVar1,uVar10,uVar1);
  if ((iVar4 != 0) || ((uVar1 & 0x7fff000000000000) == 0x7fff000000000000)) {
    uVar10 = *param_2;
    param_1[1] = param_2[1];
    *param_1 = uVar10;
    return;
  }
  uVar5 = uVar10 >> 0x3f | uVar1 << 1;
  uVar7 = uVar1 >> 0x30 & 0x7fff;
  iVar4 = (int)LZCOUNT(uVar5);
  if (uVar5 == 0) {
    iVar4 = (int)LZCOUNT(uVar10 << 1) + 0x40;
  }
  iVar4 = 0xf - iVar4;
  uVar5 = uVar1 & 0x8000000000000000;
  if (uVar7 != 0) {
    iVar4 = (int)uVar7;
  }
  uVar9 = (uint)param_3;
  if ((int)uVar9 < 0) {
    uVar2 = -uVar9;
    if (uVar9 + iVar4 != 0 && (int)(uVar9 + iVar4) < 0 == SCARRY4(uVar9,iVar4)) {
      uVar5 = uVar1 - ((ulonglong)uVar2 << 0x30);
      *param_1 = uVar10;
      goto LAB_14000a5b4;
    }
    if (-0x70 - iVar4 <= (int)uVar9) {
      uVar7 = (uVar10 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar10 & 0x5555555555555555) << 1;
      uVar7 = (uVar7 & 0xcccccccccccccccc) >> 2 | (uVar7 & 0x3333333333333333) << 2;
      uVar7 = (uVar7 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar7 & 0xf0f0f0f0f0f0f0f) << 4;
      uVar7 = (uVar7 & 0xff00ff00ff00ff00) >> 8 | (uVar7 & 0xff00ff00ff00ff) << 8;
      uVar7 = (uVar7 & 0xffff0000ffff0000) >> 0x10 | (uVar7 & 0xffff0000ffff) << 0x10;
      uVar6 = (uVar1 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar1 & 0x5555555555555555) << 1;
      uVar6 = (uVar6 & 0xcccccccccccccccc) >> 2 | (uVar6 & 0x3333333333333333) << 2;
      uVar6 = (uVar6 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar6 & 0xf0f0f0f0f0f0f0f) << 4;
      uVar6 = (uVar6 & 0xff00ff00ff00ff00) >> 8 | (uVar6 & 0xff00ff00ff00ff) << 8;
      uVar6 = (uVar6 & 0xffff0000ffff0000) >> 0x10 | (uVar6 & 0xffff0000ffff) << 0x10;
      uVar9 = (1 - uVar9) - iVar4;
      if ((int)uVar9 <= (int)uVar2) {
        uVar2 = uVar9;
      }
      uVar2 = uVar2 + 0x7f;
      uVar9 = (uint)LZCOUNT(uVar7 >> 0x20 | uVar7 << 0x20);
      if (uVar10 == 0) {
        uVar9 = (int)LZCOUNT(uVar6 >> 0x20 | uVar6 << 0x20) + 0x40;
      }
      uVar7 = 0x1000000000000;
      if (iVar4 < 1) {
        uVar7 = 0;
      }
      uVar7 = uVar7 | uVar1 & 0xffffffffffff;
      uVar6 = uVar7 >> ((ulonglong)uVar2 & 0x3f);
      bVar3 = (uVar2 & 0x40) == 0;
      uVar1 = uVar6;
      if (bVar3) {
        uVar1 = (uVar7 << 1) << ((ulonglong)~uVar2 & 0x3f) | uVar10 >> ((ulonglong)uVar2 & 0x3f);
      }
      uVar10 = 0;
      if (bVar3) {
        uVar10 = uVar6;
      }
      if (uVar1 == 0xffffffffffffffff) {
        uVar10 = uVar10 + 1;
      }
      uVar5 = uVar5 | uVar10 >> 1;
      *param_1 = (uVar1 + 1 >> 1 | uVar10 << 0x3f) &
                 ((ulonglong)(uVar9 == (uVar2 & 0x7f)) ^ 0xffffffffffffffff);
      goto LAB_14000a5b4;
    }
  }
  else {
    if ((int)uVar9 <= 0x7ffe - iVar4) {
      if ((int)(iVar4 + uVar9) < 1) {
        uVar8 = uVar10 << (param_3 & 0x3f);
        uVar7 = uVar8;
        uVar6 = 0;
        if ((param_3 & 0x40) == 0) {
          uVar7 = uVar1 << (param_3 & 0x3f) | (uVar10 >> 1) >> ((ulonglong)~uVar9 & 0x3f);
          uVar6 = uVar8;
        }
      }
      else {
        if (0 < iVar4) {
          uVar5 = uVar1 + (param_3 << 0x30);
          *param_1 = uVar10;
          goto LAB_14000a5b4;
        }
        uVar2 = 1 - iVar4;
        uVar8 = uVar10 << ((ulonglong)uVar2 & 0x3f);
        bVar3 = (uVar2 & 0x40) == 0;
        uVar7 = uVar8;
        if (bVar3) {
          uVar7 = uVar1 << ((ulonglong)uVar2 & 0x3f) |
                  (uVar10 >> 1) >> ((ulonglong)(iVar4 - 2) & 0x3f);
        }
        uVar7 = uVar7 & 0xffffffffffff | (ulonglong)(iVar4 + uVar9) << 0x30;
        uVar6 = 0;
        if (bVar3) {
          uVar6 = uVar8;
        }
      }
      uVar5 = uVar7 | uVar5;
      *param_1 = uVar6;
      goto LAB_14000a5b4;
    }
    uVar5 = uVar5 | 0x7fff000000000000;
  }
  *param_1 = 0;
LAB_14000a5b4:
  param_1[1] = uVar5;
  return;
}

