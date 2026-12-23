
ulong128 __muloti4(ulong128 param_1,ulong128 param_2,int *param_3)

{
  bool bVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  longlong lVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  
  uVar11 = SUB168((undefined1  [16])param_2 >> 0x40,0);
  uVar10 = (ulonglong)param_2;
  uVar9 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar8 = (ulonglong)param_1;
  *param_3 = 0;
  if (uVar9 == (longlong)uVar8 >> 0x3f && uVar11 == (longlong)uVar10 >> 0x3f) {
    lVar12 = SUB168(SEXT816((longlong)uVar8) * SEXT816((longlong)uVar10),8);
    bVar1 = false;
    if ((longlong)uVar9 < 0) goto LAB_1400231e4;
LAB_1400231f0:
    if (!bVar1) goto LAB_1400231fc;
  }
  else {
    auVar2._8_8_ = 0;
    auVar2._0_8_ = uVar8;
    auVar5._8_8_ = 0;
    auVar5._0_8_ = uVar10;
    uVar13 = SUB168(auVar2 * auVar5,8);
    auVar3._8_8_ = 0;
    auVar3._0_8_ = uVar9;
    auVar6._8_8_ = 0;
    auVar6._0_8_ = uVar10;
    uVar14 = uVar9 * uVar10 + uVar13;
    auVar4._8_8_ = 0;
    auVar4._0_8_ = uVar8;
    auVar7._8_8_ = 0;
    auVar7._0_8_ = uVar11;
    uVar13 = SUB168(auVar3 * auVar6,8) + ((longlong)uVar9 >> 0x3f) * uVar10 +
             (ulonglong)CARRY8(uVar9 * uVar10,uVar13);
    lVar12 = uVar8 * uVar11 + uVar14;
    uVar14 = SUB168(auVar4 * auVar7,8) + uVar8 * ((longlong)uVar11 >> 0x3f) +
             (ulonglong)CARRY8(uVar8 * uVar11,uVar14);
    bVar1 = uVar9 * uVar11 + uVar13 + uVar14 != lVar12 >> 0x3f ||
            SUB168(SEXT816((longlong)uVar9) * SEXT816((longlong)uVar11),8) +
            ((longlong)uVar13 >> 0x3f) + ((longlong)uVar14 >> 0x3f) +
            (ulonglong)CARRY8(uVar13,uVar14) + (ulonglong)CARRY8(uVar9 * uVar11,uVar13 + uVar14) !=
            lVar12 >> 0x3f;
    if (-1 < (longlong)uVar9) goto LAB_1400231f0;
LAB_1400231e4:
    if (uVar10 != 0 || uVar11 != 0x8000000000000000) goto LAB_1400231f0;
  }
  *param_3 = 1;
LAB_1400231fc:
  return CONCAT88(lVar12,uVar8 * uVar10);
}

