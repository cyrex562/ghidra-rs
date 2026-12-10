
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong _fact(uint param_1)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  ulong uVar4;
  uint uVar5;
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined4 uVar10;
  undefined4 uVar14;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  uint uVar15;
  undefined4 uVar16;
  int iVar18;
  int iVar19;
  undefined4 uVar20;
  uint uVar21;
  undefined1 auVar17 [16];
  ulong uVar22;
  ulong uVar23;
  
  uVar4 = 1;
  if (1 < (int)param_1) {
    uVar3 = param_1;
    if (8 < param_1) {
      uVar5 = param_1 - 1 & 0xfffffff8;
      auVar6._4_4_ = param_1 - 1;
      auVar6._0_4_ = param_1;
      auVar6._8_4_ = param_1 - 2;
      auVar6._12_4_ = param_1 - 3;
      auVar7 = _DAT_100001850;
      auVar12 = _DAT_100001850;
      uVar3 = uVar5;
      do {
        uVar15 = auVar6._0_4_;
        auVar17._0_4_ = uVar15 - 4;
        iVar18 = auVar6._4_4_;
        auVar17._4_4_ = iVar18 - 4;
        iVar19 = auVar6._8_4_;
        uVar21 = auVar6._12_4_;
        auVar17._8_4_ = iVar19 + -4;
        auVar17._12_4_ = uVar21 - 4;
        uVar22 = (ulong)uVar15 * (ulong)auVar7._0_4_;
        uVar10 = (undefined4)uVar22;
        uVar14 = (undefined4)((auVar6._8_8_ & 0xffffffff) * (ulong)auVar7._8_4_);
        auVar8._4_4_ = uVar14;
        auVar8._0_4_ = uVar10;
        uVar2 = iVar18 * auVar7._4_4_;
        uVar23 = (ulong)uVar21 * (ulong)auVar7._12_4_;
        auVar8._8_4_ = uVar14;
        auVar8._12_4_ = (int)uVar23;
        auVar7._8_8_ = auVar8._8_8_;
        auVar7._4_4_ = uVar2;
        auVar7._0_4_ = uVar10;
        uVar4 = (ulong)auVar17._0_4_ * (ulong)auVar12._0_4_;
        auVar11._4_4_ = auVar12._4_4_;
        auVar11._12_4_ = auVar12._12_4_;
        auVar11._0_4_ = auVar11._4_4_;
        auVar11._8_4_ = auVar11._12_4_;
        uVar16 = (undefined4)uVar4;
        uVar20 = (undefined4)((auVar17._8_8_ & 0xffffffff) * (ulong)auVar12._8_4_);
        auVar13._4_4_ = uVar20;
        auVar13._0_4_ = uVar16;
        uVar10 = (undefined4)((ulong)auVar11._4_4_ * (ulong)auVar17._4_4_);
        uVar14 = (undefined4)((auVar11._8_8_ & 0xffffffff) * (ulong)auVar17._12_4_);
        auVar13._8_4_ = uVar20;
        auVar13._12_4_ = uVar14;
        auVar12._8_8_ = auVar13._8_8_;
        auVar12._4_4_ = uVar10;
        auVar12._0_4_ = uVar16;
        auVar6._0_4_ = uVar15 - 8;
        auVar6._4_4_ = iVar18 + -8;
        auVar6._8_4_ = iVar19 + -8;
        auVar6._12_4_ = uVar21 - 8;
        uVar3 = uVar3 - 8;
      } while (uVar3 != 0);
      auVar9._4_4_ = uVar10;
      auVar9._0_4_ = uVar10;
      auVar9._8_4_ = uVar14;
      auVar9._12_4_ = uVar14;
      uVar4 = (((auVar9._8_8_ & 0xffffffff) * (uVar23 & 0xffffffff) & 0xffffffff) *
               (((ulong)auVar11._4_4_ * (ulong)auVar17._4_4_ & 0xffffffff) * (ulong)uVar2 &
               0xffffffff) & 0xffffffff) *
              (((auVar12._8_8_ & 0xffffffff) * (auVar7._8_8_ & 0xffffffff) & 0xffffffff) *
               ((uVar4 & 0xffffffff) * (uVar22 & 0xffffffff) & 0xffffffff) & 0xffffffff) &
              0xffffffff;
      uVar3 = param_1 - uVar5;
      if (param_1 - 1 == uVar5) {
        return uVar4;
      }
    }
    do {
      uVar4 = (ulong)((int)uVar4 * uVar3);
      bVar1 = 2 < uVar3;
      uVar3 = uVar3 - 1;
    } while (bVar1);
  }
  return uVar4;
}

