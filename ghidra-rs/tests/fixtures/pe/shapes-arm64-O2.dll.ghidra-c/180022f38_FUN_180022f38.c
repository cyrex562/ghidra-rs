
undefined1  [16]
FUN_180022f38(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4,
             undefined4 *param_5)

{
  bool bVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  longlong lVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  undefined1 auVar11 [16];
  
  *param_5 = 0;
  if (param_2 == (longlong)param_1 >> 0x3f && param_4 == (longlong)param_3 >> 0x3f) {
    lVar8 = SUB168(SEXT816((longlong)param_1) * SEXT816((longlong)param_3),8);
    bVar1 = false;
    if ((longlong)param_2 < 0) goto LAB_180022fd4;
LAB_180022fe0:
    if (!bVar1) goto LAB_180022fec;
  }
  else {
    auVar2._8_8_ = 0;
    auVar2._0_8_ = param_1;
    auVar5._8_8_ = 0;
    auVar5._0_8_ = param_3;
    uVar9 = SUB168(auVar2 * auVar5,8);
    auVar3._8_8_ = 0;
    auVar3._0_8_ = param_2;
    auVar6._8_8_ = 0;
    auVar6._0_8_ = param_3;
    uVar10 = param_2 * param_3 + uVar9;
    auVar4._8_8_ = 0;
    auVar4._0_8_ = param_1;
    auVar7._8_8_ = 0;
    auVar7._0_8_ = param_4;
    uVar9 = SUB168(auVar3 * auVar6,8) + ((longlong)param_2 >> 0x3f) * param_3 +
            (ulonglong)CARRY8(param_2 * param_3,uVar9);
    lVar8 = param_1 * param_4 + uVar10;
    uVar10 = SUB168(auVar4 * auVar7,8) + param_1 * ((longlong)param_4 >> 0x3f) +
             (ulonglong)CARRY8(param_1 * param_4,uVar10);
    bVar1 = param_2 * param_4 + uVar9 + uVar10 != lVar8 >> 0x3f ||
            SUB168(SEXT816((longlong)param_2) * SEXT816((longlong)param_4),8) +
            ((longlong)uVar9 >> 0x3f) + ((longlong)uVar10 >> 0x3f) + (ulonglong)CARRY8(uVar9,uVar10)
            + (ulonglong)CARRY8(param_2 * param_4,uVar9 + uVar10) != lVar8 >> 0x3f;
    if (-1 < (longlong)param_2) goto LAB_180022fe0;
LAB_180022fd4:
    if (param_3 != 0 || param_4 != 0x8000000000000000) goto LAB_180022fe0;
  }
  *param_5 = 1;
LAB_180022fec:
  auVar11._0_8_ = param_1 * param_3;
  auVar11._8_8_ = lVar8;
  return auVar11;
}

