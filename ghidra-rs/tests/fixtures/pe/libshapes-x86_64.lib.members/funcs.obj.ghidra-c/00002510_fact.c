
ulonglong fact(uint param_1)

{
  bool bVar1;
  ulonglong uVar2;
  uint uVar3;
  ulonglong uVar4;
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
  ulonglong uVar17;
  uint uVar19;
  int iVar20;
  undefined4 uVar21;
  uint uVar22;
  undefined1 auVar18 [16];
  ulonglong uVar23;
  
  uVar4 = 1;
  if (1 < (int)param_1) {
    uVar3 = param_1;
    if (8 < param_1) {
      uVar5 = param_1 - 1 & 0xfffffff8;
      auVar6._0_4_ = param_1 + 0xd6f0f66;
      auVar6._4_4_ = param_1 + 0x10;
      auVar6._8_4_ = param_1 + 0x156f0f66;
      auVar6._12_4_ = param_1 + 0x20;
      auVar7 = auRam0000000000002571;
      auVar12 = auRam0000000000002571;
      uVar3 = uVar5;
      do {
        uVar15 = auVar6._0_4_;
        auVar18._0_4_ = uVar15 + 0x66f06f0f;
        uVar19 = auVar6._4_4_;
        auVar18._4_4_ = uVar19 + 0x66f1f40f;
        iVar20 = auVar6._8_4_;
        uVar22 = auVar6._12_4_;
        auVar18._8_4_ = iVar20 + -0xa368ff1;
        auVar18._12_4_ = uVar22 + 0xf6700f66;
        uVar23 = (ulonglong)uVar15 * (ulonglong)auVar7._0_4_;
        uVar10 = (undefined4)uVar23;
        uVar14 = (undefined4)((auVar6._8_8_ & 0xffffffff) * (ulonglong)auVar7._8_4_);
        auVar8._4_4_ = uVar14;
        auVar8._0_4_ = uVar10;
        uVar4 = (ulonglong)uVar19 * (ulonglong)auVar7._4_4_;
        uVar2 = (ulonglong)uVar22 * (ulonglong)auVar7._12_4_;
        auVar8._8_4_ = uVar14;
        auVar8._12_4_ = (int)uVar2;
        auVar7._8_8_ = auVar8._8_8_;
        auVar7._4_4_ = (int)uVar4;
        auVar7._0_4_ = uVar10;
        uVar17 = (ulonglong)auVar18._0_4_ * (ulonglong)auVar12._0_4_;
        auVar11._4_4_ = auVar12._4_4_;
        auVar11._12_4_ = auVar12._12_4_;
        auVar11._0_4_ = auVar11._4_4_;
        auVar11._8_4_ = auVar11._12_4_;
        uVar16 = (undefined4)uVar17;
        uVar21 = (undefined4)((auVar18._8_8_ & 0xffffffff) * (ulonglong)auVar12._8_4_);
        auVar13._4_4_ = uVar21;
        auVar13._0_4_ = uVar16;
        uVar10 = (undefined4)((ulonglong)auVar11._4_4_ * (ulonglong)auVar18._4_4_);
        uVar14 = (undefined4)((auVar11._8_8_ & 0xffffffff) * (ulonglong)auVar18._12_4_);
        auVar13._8_4_ = uVar21;
        auVar13._12_4_ = uVar14;
        auVar12._8_8_ = auVar13._8_8_;
        auVar12._4_4_ = uVar10;
        auVar12._0_4_ = uVar16;
        auVar6._0_4_ = uVar15 + 0xf66f9f4;
        auVar6._4_4_ = uVar19 + 0x66e8ff70;
        auVar6._8_4_ = iVar20 + 0x66ce6f0f;
        auVar6._12_4_ = uVar22 + 0x66cf620f;
        uVar3 = uVar3 - 8;
      } while (uVar3 != 0);
      auVar9._4_4_ = uVar10;
      auVar9._0_4_ = uVar10;
      auVar9._8_4_ = uVar14;
      auVar9._12_4_ = uVar14;
      uVar4 = (((auVar9._8_8_ & 0xffffffff) * (uVar2 & 0xffffffff) & 0xffffffff) *
               (((ulonglong)auVar11._4_4_ * (ulonglong)auVar18._4_4_ & 0xffffffff) *
                (uVar4 & 0xffffffff) & 0xffffffff) & 0xffffffff) *
              (((auVar12._8_8_ & 0xffffffff) * (auVar7._8_8_ & 0xffffffff) & 0xffffffff) *
               ((uVar17 & 0xffffffff) * (uVar23 & 0xffffffff) & 0xffffffff) & 0xffffffff) &
              0xffffffff;
      uVar3 = param_1 - uVar5;
      if (param_1 - 1 == uVar5) {
        return uVar4;
      }
    }
    do {
      uVar4 = (ulonglong)((int)uVar4 * uVar3);
      bVar1 = 2 < uVar3;
      uVar3 = uVar3 - 1;
    } while (bVar1);
  }
  return uVar4;
}

