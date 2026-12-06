
undefined8 FUN_140028a10(ulonglong *param_1,ulonglong *param_2,undefined4 *param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  ulonglong uVar12;
  ulonglong uVar13;
  longlong lVar14;
  
  uVar12 = *param_1;
  uVar1 = param_1[1];
  uVar2 = *param_2;
  uVar3 = param_2[1];
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar12;
  auVar7._8_8_ = 0;
  auVar7._0_8_ = uVar2;
  auVar10._8_8_ = ((longlong)uVar1 >> 0x3f) * uVar2;
  auVar10._0_8_ = SUB168(auVar4 * auVar7,8);
  auVar5._8_8_ = 0;
  auVar5._0_8_ = uVar1;
  auVar8._8_8_ = 0;
  auVar8._0_8_ = uVar2;
  auVar10 = auVar5 * auVar8 + auVar10;
  uVar13 = auVar10._8_8_;
  *param_3 = 0;
  auVar11._8_8_ = ((longlong)uVar3 >> 0x3f) * uVar12;
  auVar11._0_8_ = auVar10._0_8_;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar12;
  auVar9._8_8_ = 0;
  auVar9._0_8_ = uVar3;
  auVar11 = auVar6 * auVar9 + auVar11;
  uVar12 = auVar11._8_8_;
  lVar14 = auVar11._0_8_ >> 0x3f;
  if (((longlong)uVar1 < 0 && (uVar3 == 0x8000000000000000 && uVar2 == 0)) ||
     (lVar14 != uVar1 * uVar3 + uVar12 + uVar13 ||
      SUB168(SEXT816((longlong)uVar1) * SEXT816((longlong)uVar3),8) +
      ((longlong)uVar12 >> 0x3f) + ((longlong)uVar13 >> 0x3f) + (ulonglong)CARRY8(uVar12,uVar13) +
      (ulonglong)CARRY8(uVar1 * uVar3,uVar12 + uVar13) != lVar14)) {
    *param_3 = 1;
  }
  return SUB168(auVar4 * auVar7,0);
}

