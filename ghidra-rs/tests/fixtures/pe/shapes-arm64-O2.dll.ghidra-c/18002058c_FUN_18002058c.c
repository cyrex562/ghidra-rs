
void FUN_18002058c(ulonglong *param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4)

{
  byte *pbVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  bool bVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  int *piVar12;
  byte bVar13;
  longlong lVar14;
  ulonglong *puVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  ulonglong local_50;
  ulonglong uStack_48;
  ulonglong local_40;
  ulonglong uStack_38;
  
  uVar7 = 1;
  if ((param_2 != 0) &&
     (uVar9 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar7 = uVar9 & 0x1ffff, (uVar9 & 0x1fff0) != 0)) {
    uVar7 = 0x10;
  }
  uVar9 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar9 = uVar9 + 1;
  }
  uVar7 = (uVar9 + uVar7) - 1 & -uVar7;
  uVar9 = uVar7 >> 2;
  uVar17 = (ulonglong)uVar9 & 0x3fff;
  if (uVar17 < 2) {
    if ((uVar9 & 0x3fff) == 0) {
      return;
    }
    if (uVar17 == 1) {
      uVar7 = FUN_180020a98(param_3,param_4);
      *(uint *)param_1 = uVar7;
      return;
    }
  }
  else {
    if (uVar17 == 2) {
      uVar17 = FUN_180020a0c(param_3,param_4);
      *param_1 = uVar17;
      return;
    }
    if (uVar17 == 3) {
      auVar20 = FUN_18002092c(param_3,param_4);
      *(int *)param_1 = auVar20._0_4_;
      *(longlong *)((longlong)param_1 + 4) = auVar20._4_8_;
      return;
    }
    if (uVar17 == 4) {
      auVar20 = FUN_18002092c(param_3,param_4);
      *(int *)param_1 = auVar20._0_4_;
      *(int *)((longlong)param_1 + 0xc) = auVar20._12_4_;
      *(longlong *)((longlong)param_1 + 4) = auVar20._4_8_;
      return;
    }
  }
  uVar9 = (ushort)(param_4 >> 0x30) & 0x7fff;
  uVar18 = (ulonglong)uVar7 & 0xffff;
  uVar10 = param_4;
  if (uVar9 == 0x7fff) {
    iVar8 = 0;
    uVar11 = 0;
    if (param_3 != 0 || (param_4 & 0xffffffffffff) != 0) {
      uVar11 = param_3;
    }
  }
  else if ((param_4 & 0x7fff000000000000) == 0) {
    if (param_3 == 0 && (param_4 & 0xffffffffffff) == 0) {
      iVar8 = 0;
      uVar11 = 0;
    }
    else {
      uVar10 = param_3 >> 0x30 | param_4 << 0x10;
      uVar7 = (uint)LZCOUNT(uVar10);
      if (uVar10 == 0) {
        uVar7 = (int)LZCOUNT(param_3 << 0x10) + 0x40;
      }
      uVar9 = uVar7 + 1;
      uVar16 = param_3 << ((ulonglong)uVar9 & 0x3f);
      bVar6 = (uVar9 & 0x40) == 0;
      uVar10 = uVar16;
      if (bVar6) {
        uVar10 = param_4 << ((ulonglong)uVar9 & 0x3f) | (param_3 >> 1) >> ((ulonglong)~uVar9 & 0x3f)
        ;
      }
      uVar11 = 0;
      if (bVar6) {
        uVar11 = uVar16;
      }
      bVar6 = 0x6e < (uVar7 & 0x7f);
      if (bVar6) {
        uVar10 = 0;
      }
      if (bVar6) {
        uVar11 = 0;
      }
      iVar8 = -0x3ffe - uVar7;
      uVar10 = param_4 & 0x8000000000000000 | uVar10 & 0xffffffffffff | 0x3ffe000000000000;
    }
  }
  else {
    iVar8 = uVar9 - 0x3ffe;
    uVar11 = param_3;
    uVar10 = param_4 & 0x8000ffffffffffff | 0x3ffe000000000000;
  }
  uVar7 = 0x71;
  if ((longlong)iVar8 == uVar18 * 8) {
    uVar7 = 0x72;
  }
  uVar2 = iVar8 - uVar7;
  uVar9 = uVar2 & ((int)uVar2 >> 0x1f ^ 0xffffffffU);
  if (uVar2 != 0 && (int)uVar7 <= iVar8) {
    local_50 = uVar11;
    uStack_48 = uVar10;
    FUN_18000a1b4(&local_40,&local_50,(ulonglong)uVar7);
    param_3 = local_40;
    param_4 = uStack_38;
  }
  auVar20 = FUN_18002092c(param_3,param_4);
  uVar10 = (ulonglong)(uVar9 >> 5);
  iVar8 = -(auVar20._12_4_ >> 0x11 & 1);
  if (uVar10 != 0) {
    lVar14 = uVar10 << 2;
    puVar15 = param_1;
    do {
      lVar14 = lVar14 + -4;
      *(undefined4 *)puVar15 = 0;
      puVar15 = (ulonglong *)((longlong)puVar15 + 4);
    } while (lVar14 != 0);
  }
  *(int *)((longlong)param_1 + uVar10 * 4) = iVar8 << (ulonglong)(uVar9 & 0x1f);
  if (uVar17 != uVar10 + 1) {
    lVar14 = uVar17 * 4 + uVar10 * -4 + -4;
    piVar12 = (int *)((longlong)param_1 + (uVar10 + 1) * 4);
    do {
      lVar14 = lVar14 + -4;
      *piVar12 = iVar8;
      piVar12 = piVar12 + 1;
    } while (lVar14 != 0);
  }
  uVar17 = (ulonglong)uVar9 & 7;
  if ((int)uVar18 == 0) {
    param_1 = (ulonglong *)0x1;
  }
  uVar10 = (auVar20._8_8_ & 0x3ffffffffffff) << uVar17;
  pbVar1 = (byte *)((longlong)param_1 + (ulonglong)(uVar9 >> 3));
  lVar14 = auVar20._0_8_ << uVar17;
  bVar13 = (byte)(uVar10 >> 0x30);
  uVar10 = uVar10 | (auVar20._0_8_ >> 1) >> ((ulonglong)~(uint)uVar17 & 0x3f);
  if ((uVar9 & 7) != 6) {
    if ((uVar9 & 7) == 7) {
      pbVar1[0xf] = pbVar1[0xf] & 0xfe | (byte)(auVar20._12_4_ >> 0x11) & 1;
    }
    else {
      bVar13 = pbVar1[0xe] & (byte)(-2 << (ulonglong)(uVar9 + 1 & 7)) | bVar13;
    }
  }
  pbVar1[0xe] = bVar13;
  auVar19._8_8_ = 0;
  auVar19._0_8_ = uVar10 >> 8 & 0xffffffffffff;
  auVar20._8_8_ = 0;
  auVar20._0_8_ = uVar10 >> 0x10 & 0xffffffffff;
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar10 >> 0x18 & 0xffffffff;
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar10 >> 0x20 & 0xffffff;
  auVar5._8_8_ = 0xffffffffffffffff;
  auVar5._0_8_ = 0x3130212011100100;
  auVar20 = a64_TBL(ZEXT816(0),auVar19,auVar20,auVar3,auVar4,auVar5);
  pbVar1[0xd] = (byte)(uVar10 >> 0x28);
  *pbVar1 = *pbVar1 & ((byte)(-1 << uVar17) ^ 0xff) | (byte)lVar14;
  *(uint *)(pbVar1 + 9) = CONCAT13(auVar20[6],CONCAT12(auVar20[4],CONCAT11(auVar20[2],auVar20[0])));
  *(ulonglong *)(pbVar1 + 1) = CONCAT17((char)uVar10,(int7)((ulonglong)lVar14 >> 8));
  return;
}

