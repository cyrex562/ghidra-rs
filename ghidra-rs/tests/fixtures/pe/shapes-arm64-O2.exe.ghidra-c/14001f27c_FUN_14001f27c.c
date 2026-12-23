
void FUN_14001f27c(ulonglong *param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4)

{
  byte *pbVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  ushort uVar5;
  int iVar6;
  uint uVar7;
  ulonglong uVar8;
  byte bVar9;
  uint uVar10;
  longlong lVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  
  uVar7 = 1;
  if ((param_2 != 0) &&
     (uVar10 = 1 << (ulonglong)
                    (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar7 = uVar10 & 0x1ffff, (uVar10 & 0x1fff0) != 0)) {
    uVar7 = 0x10;
  }
  uVar10 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar10 = uVar10 + 1;
  }
  uVar7 = (uVar10 + uVar7) - 1 & -uVar7;
  uVar10 = uVar7 >> 2 & 0x3fff;
  if (uVar10 < 2) {
    if (uVar10 == 0) {
      return;
    }
    if (uVar10 == 1) {
      uVar12 = FUN_14001f69c(param_3,param_4);
      *(int *)param_1 = (int)uVar12;
      return;
    }
  }
  else {
    if (uVar10 == 2) {
      uVar12 = FUN_14001f618(param_3,param_4);
      *param_1 = uVar12;
      return;
    }
    if (uVar10 == 3) {
      auVar15 = FUN_14001f548(param_3,param_4);
      *(int *)param_1 = auVar15._0_4_;
      *(longlong *)((longlong)param_1 + 4) = auVar15._4_8_;
      return;
    }
    if (uVar10 == 4) {
      auVar15 = FUN_14001f548(param_3,param_4);
      *(int *)param_1 = auVar15._0_4_;
      *(int *)((longlong)param_1 + 0xc) = auVar15._12_4_;
      *(longlong *)((longlong)param_1 + 4) = auVar15._4_8_;
      return;
    }
  }
  uVar5 = (ushort)(param_4 >> 0x30);
  uVar10 = uVar5 & 0x7fff;
  uVar12 = (ulonglong)uVar7 & 0xffff;
  if (uVar10 - 1 < 0x7ffe) {
    if (uVar10 < 0x4070) {
      uVar10 = 0x406f;
    }
    if (0x406 < (uVar5 >> 4 & 0x7ff)) {
      uVar13 = param_4 & 0x8000ffffffffffff;
      iVar6 = FUN_14001c208(param_3,uVar13 | 0x3ffe000000000000,param_3,uVar13 | 0x3ffe000000000000)
      ;
      param_4 = uVar13 | 0x406f000000000000;
      if (iVar6 != 0) {
        param_4 = uVar13 | 0x3ffe000000000000;
      }
    }
    uVar13 = (ulonglong)(uVar10 + 0x7fffbf91 & 0x7fffffff);
    auVar15 = FUN_14001f548(param_3,param_4);
  }
  else {
    uVar13 = 0;
    auVar15 = FUN_14001f548(param_3,param_4);
  }
  if ((int)uVar12 == 0) {
    param_1 = (ulonglong *)0x1;
  }
  else {
    uVar8 = 0;
    do {
      *(undefined4 *)((longlong)param_1 + uVar8) = 0;
      uVar8 = uVar8 + 4;
    } while (uVar12 != uVar8);
  }
  uVar12 = uVar13 & 7;
  pbVar1 = (byte *)((longlong)param_1 + (uVar13 >> 3));
  uVar8 = (auVar15._8_8_ & 0x1ffffffffffff) << uVar12;
  lVar11 = auVar15._0_8_ << uVar12;
  bVar9 = (byte)(uVar8 >> 0x30);
  uVar7 = (uint)uVar13 & 7;
  uVar8 = uVar8 | (auVar15._0_8_ >> 1) >> ((ulonglong)~(uint)uVar12 & 0x3f);
  if ((~(uint)uVar13 & 7) != 0) {
    bVar9 = pbVar1[0xe] & (byte)(-2 << (ulonglong)uVar7) | bVar9;
  }
  pbVar1[0xe] = bVar9;
  auVar14._8_8_ = 0;
  auVar14._0_8_ = uVar8 >> 8 & 0xffffffffffff;
  auVar15._8_8_ = 0;
  auVar15._0_8_ = uVar8 >> 0x10 & 0xffffffffff;
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar8 >> 0x18 & 0xffffffff;
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar8 >> 0x20 & 0xffffff;
  auVar4._8_8_ = 0xffffffffffffffff;
  auVar4._0_8_ = 0x3130212011100100;
  auVar15 = a64_TBL(ZEXT816(0),auVar14,auVar15,auVar2,auVar3,auVar4);
  pbVar1[0xd] = (byte)(uVar8 >> 0x28);
  *pbVar1 = *pbVar1 & ((byte)(-1 << (ulonglong)uVar7) ^ 0xff) | (byte)lVar11;
  *(uint *)(pbVar1 + 9) = CONCAT13(auVar15[6],CONCAT12(auVar15[4],CONCAT11(auVar15[2],auVar15[0])));
  *(ulonglong *)(pbVar1 + 1) = CONCAT17((char)uVar8,(int7)((ulonglong)lVar11 >> 8));
  return;
}

