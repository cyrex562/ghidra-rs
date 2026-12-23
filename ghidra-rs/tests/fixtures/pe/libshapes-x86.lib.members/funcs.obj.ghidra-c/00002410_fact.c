
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* fact */

int __cdecl fact(uint param_1)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  int iVar9;
  undefined4 uVar13;
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  int iVar14;
  int iVar15;
  int iVar17;
  int iVar18;
  undefined4 uVar19;
  uint uVar20;
  undefined1 auVar16 [16];
  int iVar21;
  ulonglong uVar22;
  
  iVar2 = 1;
  if (1 < (int)param_1) {
    uVar3 = param_1;
    if (8 < param_1) {
      uVar4 = param_1 - 1 & 0xfffffff8;
      auVar5._0_4_ = param_1 + _DAT_00000000;
      auVar5._4_4_ = param_1 + iRam00000004;
      auVar5._8_4_ = param_1 + iRam00000008;
      auVar5._12_4_ = param_1 + iRam0000000c;
      uVar3 = uVar4;
      auVar6 = _DAT_00000010;
      auVar11 = _DAT_00000010;
      do {
        iVar14 = auVar5._0_4_;
        auVar16._0_4_ = iVar14 + _DAT_00000020;
        iVar17 = auVar5._4_4_;
        auVar16._4_4_ = iVar17 + iRam00000024;
        iVar18 = auVar5._8_4_;
        uVar20 = auVar5._12_4_;
        auVar16._8_4_ = iVar18 + iRam00000028;
        auVar16._12_4_ = uVar20 + iRam0000002c;
        iVar21 = iVar14 * auVar6._0_4_;
        uVar13 = (undefined4)((auVar5._8_8_ & 0xffffffff) * (ulonglong)auVar6._8_4_);
        auVar7._4_4_ = uVar13;
        auVar7._0_4_ = iVar21;
        iVar2 = iVar17 * auVar6._4_4_;
        uVar22 = (ulonglong)uVar20 * (ulonglong)auVar6._12_4_;
        auVar7._8_4_ = uVar13;
        auVar7._12_4_ = (int)uVar22;
        auVar6._8_8_ = auVar7._8_8_;
        auVar6._4_4_ = iVar2;
        auVar6._0_4_ = iVar21;
        iVar15 = auVar16._0_4_ * auVar11._0_4_;
        auVar10._4_4_ = auVar11._4_4_;
        auVar10._12_4_ = auVar11._12_4_;
        auVar10._0_4_ = auVar10._4_4_;
        auVar10._8_4_ = auVar10._12_4_;
        uVar19 = (undefined4)((auVar16._8_8_ & 0xffffffff) * (ulonglong)auVar11._8_4_);
        auVar12._4_4_ = uVar19;
        auVar12._0_4_ = iVar15;
        iVar9 = auVar10._4_4_ * auVar16._4_4_;
        uVar13 = (undefined4)((auVar10._8_8_ & 0xffffffff) * (ulonglong)auVar16._12_4_);
        auVar12._8_4_ = uVar19;
        auVar12._12_4_ = uVar13;
        auVar11._8_8_ = auVar12._8_8_;
        auVar11._4_4_ = iVar9;
        auVar11._0_4_ = iVar15;
        auVar5._0_4_ = iVar14 + _DAT_00000030;
        auVar5._4_4_ = iVar17 + iRam00000034;
        auVar5._8_4_ = iVar18 + iRam00000038;
        auVar5._12_4_ = uVar20 + iRam0000003c;
        uVar3 = uVar3 - 8;
      } while (uVar3 != 0);
      auVar8._4_4_ = iVar9;
      auVar8._0_4_ = iVar9;
      auVar8._8_4_ = uVar13;
      auVar8._12_4_ = uVar13;
      iVar2 = (int)((auVar8._8_8_ & 0xffffffff) * (uVar22 & 0xffffffff)) * iVar9 * iVar2 *
              (int)((auVar11._8_8_ & 0xffffffff) * (auVar6._8_8_ & 0xffffffff)) * iVar15 * iVar21;
      uVar3 = param_1 - uVar4;
      if (param_1 - 1 == uVar4) {
        return iVar2;
      }
    }
    do {
      iVar2 = iVar2 * uVar3;
      bVar1 = 2 < uVar3;
      uVar3 = uVar3 - 1;
    } while (bVar1);
  }
  return iVar2;
}

