
ulonglong FUN_140077180(longlong param_1,uint param_2)

{
  longlong lVar1;
  int iVar2;
  ulonglong uVar3;
  ushort uVar4;
  longlong lVar5;
  uint uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ushort *puVar9;
  byte *pbVar10;
  short sVar11;
  short sVar14;
  short sVar15;
  short sVar16;
  short sVar17;
  short sVar18;
  short sVar19;
  short sVar20;
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  uint uVar21;
  short sVar22;
  short sVar23;
  short sVar24;
  short sVar25;
  short sVar26;
  short sVar27;
  short sVar28;
  short sVar29;
  
  uVar4 = (ushort)param_2;
  if ((short)uVar4 < 0) {
    return (ulonglong)param_2;
  }
  if ((*(uint *)(param_1 + 0x30) & 0x20) == 0) {
    return (ulonglong)param_2;
  }
  uVar6 = (uint)(short)uVar4;
  lVar1 = *(longlong *)(param_1 + 8);
  if (uVar4 == 0) {
    uVar3 = 0;
    goto LAB_14007744b;
  }
  if (uVar4 < 4) {
    uVar7 = 0;
    uVar3 = 0;
  }
  else {
    if (uVar4 < 0x10) {
      uVar21 = 0;
      uVar8 = 0;
    }
    else {
      uVar7 = (ulonglong)(uVar6 & 0x7ff0);
      sVar11 = 0;
      sVar14 = 0;
      sVar15 = 0;
      sVar16 = 0;
      sVar17 = 0;
      sVar18 = 0;
      sVar19 = 0;
      sVar20 = 0;
      lVar5 = 0;
      sVar22 = 0;
      sVar23 = 0;
      sVar24 = 0;
      sVar25 = 0;
      sVar26 = 0;
      sVar27 = 0;
      sVar28 = 0;
      sVar29 = 0;
      do {
        sVar22 = sVar22 + ((*(ushort *)(lVar1 + 0x12 + lVar5) ^ 0xffff) >> 5 & 1);
        sVar23 = sVar23 + ((*(ushort *)(lVar1 + 0x2a + lVar5) ^ 0xffff) >> 5 & 1);
        sVar24 = sVar24 + ((*(ushort *)(lVar1 + 0x42 + lVar5) ^ 0xffff) >> 5 & 1);
        sVar25 = sVar25 + ((*(ushort *)(lVar1 + 0x5a + lVar5) ^ 0xffff) >> 5 & 1);
        sVar26 = sVar26 + ((*(ushort *)(lVar1 + 0x72 + lVar5) ^ 0xffff) >> 5 & 1);
        sVar27 = sVar27 + ((*(ushort *)(lVar1 + 0x8a + lVar5) ^ 0xffff) >> 5 & 1);
        sVar28 = sVar28 + ((*(ushort *)(lVar1 + 0xa2 + lVar5) ^ 0xffff) >> 5 & 1);
        sVar29 = sVar29 + ((*(ushort *)(lVar1 + 0xba + lVar5) ^ 0xffff) >> 5 & 1);
        sVar11 = sVar11 + ((*(ushort *)(lVar1 + 0xd2 + lVar5) ^ 0xffff) >> 5 & 1);
        sVar14 = sVar14 + ((*(ushort *)(lVar1 + 0xea + lVar5) ^ 0xffff) >> 5 & 1);
        sVar15 = sVar15 + ((*(ushort *)(lVar1 + 0x102 + lVar5) ^ 0xffff) >> 5 & 1);
        sVar16 = sVar16 + ((*(ushort *)(lVar1 + 0x11a + lVar5) ^ 0xffff) >> 5 & 1);
        sVar17 = sVar17 + ((*(ushort *)(lVar1 + 0x132 + lVar5) ^ 0xffff) >> 5 & 1);
        sVar18 = sVar18 + ((*(ushort *)(lVar1 + 0x14a + lVar5) ^ 0xffff) >> 5 & 1);
        sVar19 = sVar19 + ((*(ushort *)(lVar1 + 0x162 + lVar5) ^ 0xffff) >> 5 & 1);
        sVar20 = sVar20 + ((*(ushort *)(lVar1 + 0x17a + lVar5) ^ 0xffff) >> 5 & 1);
        lVar5 = lVar5 + 0x180;
      } while ((ulonglong)(uVar6 * 8 & 0x3ff80) * 3 != lVar5);
      sVar14 = sVar20 + sVar29 + sVar16 + sVar25 + sVar18 + sVar27 + sVar14 + sVar23;
      uVar21 = CONCAT22(sVar14,sVar14 + sVar19 + sVar28 + sVar15 + sVar24 +
                                        sVar17 + sVar26 + sVar11 + sVar22);
      uVar3 = (ulonglong)uVar21;
      if ((uVar6 & 0x7ff0) == uVar6) goto LAB_14007744b;
      uVar8 = uVar7;
      if ((uVar6 & 0xc) == 0) goto LAB_140077418;
    }
    uVar7 = (ulonglong)(uVar6 & 0x7ffc);
    puVar9 = (ushort *)(lVar1 + uVar8 * 0x18 + 0x5a);
    lVar5 = uVar8 - uVar7;
    auVar12 = ZEXT416(uVar21 & 0xffff);
    do {
      auVar13._0_2_ = auVar12._0_2_ + ((puVar9[-0x24] ^ 0xffff) >> 5 & 1);
      auVar13._2_2_ = auVar12._2_2_ + ((puVar9[-0x18] ^ 0xffff) >> 5 & 1);
      auVar13._4_2_ = auVar12._4_2_ + ((puVar9[-0xc] ^ 0xffff) >> 5 & 1);
      auVar13._6_2_ = auVar12._6_2_ + ((*puVar9 ^ 0xffff) >> 5 & 1);
      auVar13._8_2_ = auVar12._8_2_;
      auVar13._10_2_ = auVar12._10_2_;
      auVar13._12_2_ = auVar12._12_2_;
      auVar13._14_2_ = auVar12._14_2_;
      puVar9 = puVar9 + 0x30;
      lVar5 = lVar5 + 4;
      auVar12 = auVar13;
    } while (lVar5 != 0);
    uVar3 = (ulonglong)
            CONCAT22(auVar13._6_2_ + auVar13._2_2_,
                     auVar13._6_2_ + auVar13._2_2_ + auVar13._4_2_ + auVar13._0_2_);
    if ((uVar6 & 0x7ffc) == uVar6) goto LAB_14007744b;
  }
LAB_140077418:
  pbVar10 = (byte *)(lVar1 + uVar7 * 0x18 + 0x12);
  lVar5 = uVar6 - uVar7;
  do {
    uVar3 = CONCAT62((int6)(uVar3 >> 0x10),(short)uVar3 + (ushort)((*pbVar10 & 0x20) == 0));
    pbVar10 = pbVar10 + 0x18;
    lVar5 = lVar5 + -1;
  } while (lVar5 != 0);
LAB_14007744b:
  if ((*(byte *)(lVar1 + 0x12 + (ulonglong)uVar6 * 0x18) & 0x20) != 0) {
    iVar2 = param_2 - (int)uVar3;
    uVar3 = (ulonglong)
            CONCAT22((short)((uint)iVar2 >> 0x10),(short)iVar2 + *(short *)(param_1 + 0x38));
  }
  return uVar3;
}

