
void copy_upper(longlong param_1,longlong param_2)

{
  ulonglong uVar1;
  byte bVar2;
  ulonglong uVar3;
  byte bVar4;
  longlong lVar5;
  byte *pbVar6;
  ulonglong uVar7;
  byte *pbVar8;
  undefined8 *puVar9;
  undefined8 *puVar10;
  char cVar12;
  char cVar13;
  char cVar14;
  char cVar15;
  char cVar16;
  char cVar17;
  undefined8 uVar11;
  char cVar18;
  char cVar20;
  char cVar21;
  char cVar22;
  char cVar23;
  char cVar24;
  char cVar25;
  undefined8 uVar19;
  char cVar26;
  char cVar29;
  char cVar30;
  char cVar31;
  char cVar32;
  char cVar33;
  char cVar34;
  undefined8 uVar27;
  char cVar35;
  ulonglong uVar28;
  char cVar37;
  char cVar38;
  char cVar39;
  char cVar40;
  char cVar41;
  char cVar42;
  undefined8 uVar36;
  char cVar43;
  
                    /* 0x113c  6  copy_upper */
  lVar5 = FUN_180002698(param_2);
  uVar1 = lVar5 + 1;
  uVar7 = 0;
  uVar3 = 1;
  if (1 < uVar1) {
    uVar3 = lVar5 + 1;
  }
  if ((7 < uVar1) && (0x1f < (ulonglong)(param_1 - param_2))) {
    if (uVar1 < 0x20) {
      uVar28 = 0;
    }
    else {
      uVar7 = uVar3 & 0xffffffffffffffe0;
      puVar9 = (undefined8 *)(param_1 + 0x10);
      puVar10 = (undefined8 *)(param_2 + 0x10);
      uVar28 = uVar3 & 0xffffffffffffffe0;
      do {
        uVar19 = puVar10[-1];
        uVar11 = puVar10[-2];
        uVar36 = puVar10[1];
        uVar27 = *puVar10;
        uVar28 = uVar28 - 0x20;
        puVar10 = puVar10 + 4;
        cVar12 = (char)((ulonglong)uVar11 >> 8);
        cVar13 = (char)((ulonglong)uVar11 >> 0x10);
        cVar14 = (char)((ulonglong)uVar11 >> 0x18);
        cVar15 = (char)((ulonglong)uVar11 >> 0x20);
        cVar16 = (char)((ulonglong)uVar11 >> 0x28);
        cVar17 = (char)((ulonglong)uVar11 >> 0x30);
        cVar18 = (char)((ulonglong)uVar11 >> 0x38);
        cVar20 = (char)((ulonglong)uVar19 >> 8);
        cVar21 = (char)((ulonglong)uVar19 >> 0x10);
        cVar22 = (char)((ulonglong)uVar19 >> 0x18);
        cVar23 = (char)((ulonglong)uVar19 >> 0x20);
        cVar24 = (char)((ulonglong)uVar19 >> 0x28);
        cVar25 = (char)((ulonglong)uVar19 >> 0x30);
        cVar26 = (char)((ulonglong)uVar19 >> 0x38);
        cVar29 = (char)((ulonglong)uVar27 >> 8);
        cVar30 = (char)((ulonglong)uVar27 >> 0x10);
        cVar31 = (char)((ulonglong)uVar27 >> 0x18);
        cVar32 = (char)((ulonglong)uVar27 >> 0x20);
        cVar33 = (char)((ulonglong)uVar27 >> 0x28);
        cVar34 = (char)((ulonglong)uVar27 >> 0x30);
        cVar35 = (char)((ulonglong)uVar27 >> 0x38);
        cVar37 = (char)((ulonglong)uVar36 >> 8);
        cVar38 = (char)((ulonglong)uVar36 >> 0x10);
        cVar39 = (char)((ulonglong)uVar36 >> 0x18);
        cVar40 = (char)((ulonglong)uVar36 >> 0x20);
        cVar41 = (char)((ulonglong)uVar36 >> 0x28);
        cVar42 = (char)((ulonglong)uVar36 >> 0x30);
        cVar43 = (char)((ulonglong)uVar36 >> 0x38);
        puVar9[-1] = CONCAT17(cVar26 + (-((byte)(cVar26 + 0x9fU) < 0x1a) & 0xe0U),
                              CONCAT16(cVar25 + (-((byte)(cVar25 + 0x9fU) < 0x1a) & 0xe0U),
                                       CONCAT15(cVar24 + (-((byte)(cVar24 + 0x9fU) < 0x1a) & 0xe0U),
                                                CONCAT14(cVar23 + (-((byte)(cVar23 + 0x9fU) < 0x1a)
                                                                  & 0xe0U),
                                                         CONCAT13(cVar22 + (-((byte)(cVar22 + 0x9fU)
                                                                             < 0x1a) & 0xe0U),
                                                                  CONCAT12(cVar21 + (-((byte)(cVar21
                                                                                             + 0x9fU
                                                  ) < 0x1a) & 0xe0U),
                                                  CONCAT11(cVar20 + (-((byte)(cVar20 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           (char)uVar19 +
                                                           (-((byte)((char)uVar19 + 0x9fU) < 0x1a) &
                                                           0xe0U))))))));
        puVar9[-2] = CONCAT17(cVar18 + (-((byte)(cVar18 + 0x9fU) < 0x1a) & 0xe0U),
                              CONCAT16(cVar17 + (-((byte)(cVar17 + 0x9fU) < 0x1a) & 0xe0U),
                                       CONCAT15(cVar16 + (-((byte)(cVar16 + 0x9fU) < 0x1a) & 0xe0U),
                                                CONCAT14(cVar15 + (-((byte)(cVar15 + 0x9fU) < 0x1a)
                                                                  & 0xe0U),
                                                         CONCAT13(cVar14 + (-((byte)(cVar14 + 0x9fU)
                                                                             < 0x1a) & 0xe0U),
                                                                  CONCAT12(cVar13 + (-((byte)(cVar13
                                                                                             + 0x9fU
                                                  ) < 0x1a) & 0xe0U),
                                                  CONCAT11(cVar12 + (-((byte)(cVar12 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           (char)uVar11 +
                                                           (-((byte)((char)uVar11 + 0x9fU) < 0x1a) &
                                                           0xe0U))))))));
        puVar9[1] = CONCAT17(cVar43 + (-((byte)(cVar43 + 0x9fU) < 0x1a) & 0xe0U),
                             CONCAT16(cVar42 + (-((byte)(cVar42 + 0x9fU) < 0x1a) & 0xe0U),
                                      CONCAT15(cVar41 + (-((byte)(cVar41 + 0x9fU) < 0x1a) & 0xe0U),
                                               CONCAT14(cVar40 + (-((byte)(cVar40 + 0x9fU) < 0x1a) &
                                                                 0xe0U),
                                                        CONCAT13(cVar39 + (-((byte)(cVar39 + 0x9fU)
                                                                            < 0x1a) & 0xe0U),
                                                                 CONCAT12(cVar38 + (-((byte)(cVar38 
                                                  + 0x9fU) < 0x1a) & 0xe0U),
                                                  CONCAT11(cVar37 + (-((byte)(cVar37 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           (char)uVar36 +
                                                           (-((byte)((char)uVar36 + 0x9fU) < 0x1a) &
                                                           0xe0U))))))));
        *puVar9 = CONCAT17(cVar35 + (-((byte)(cVar35 + 0x9fU) < 0x1a) & 0xe0U),
                           CONCAT16(cVar34 + (-((byte)(cVar34 + 0x9fU) < 0x1a) & 0xe0U),
                                    CONCAT15(cVar33 + (-((byte)(cVar33 + 0x9fU) < 0x1a) & 0xe0U),
                                             CONCAT14(cVar32 + (-((byte)(cVar32 + 0x9fU) < 0x1a) &
                                                               0xe0U),
                                                      CONCAT13(cVar31 + (-((byte)(cVar31 + 0x9fU) <
                                                                          0x1a) & 0xe0U),
                                                               CONCAT12(cVar30 + (-((byte)(cVar30 + 
                                                  0x9fU) < 0x1a) & 0xe0U),
                                                  CONCAT11(cVar29 + (-((byte)(cVar29 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           (char)uVar27 +
                                                           (-((byte)((char)uVar27 + 0x9fU) < 0x1a) &
                                                           0xe0U))))))));
        puVar9 = puVar9 + 4;
      } while (uVar28 != 0);
      if (uVar1 == uVar7) {
        return;
      }
      uVar28 = uVar7;
      if ((uVar3 & 0x18) == 0) goto LAB_18000123c;
    }
    uVar7 = uVar3 & 0xfffffffffffffff8;
    lVar5 = uVar28 - uVar7;
    puVar9 = (undefined8 *)(param_1 + uVar28);
    puVar10 = (undefined8 *)(param_2 + uVar28);
    do {
      uVar11 = *puVar10;
      lVar5 = lVar5 + 8;
      cVar12 = (char)((ulonglong)uVar11 >> 8);
      cVar13 = (char)((ulonglong)uVar11 >> 0x10);
      cVar14 = (char)((ulonglong)uVar11 >> 0x18);
      cVar15 = (char)((ulonglong)uVar11 >> 0x20);
      cVar16 = (char)((ulonglong)uVar11 >> 0x28);
      cVar17 = (char)((ulonglong)uVar11 >> 0x30);
      cVar18 = (char)((ulonglong)uVar11 >> 0x38);
      uVar28 = CONCAT17(-((byte)(cVar18 + 0x9fU) < 0x1a),
                        CONCAT16(-((byte)(cVar17 + 0x9fU) < 0x1a),
                                 CONCAT15(-((byte)(cVar16 + 0x9fU) < 0x1a),
                                          CONCAT14(-((byte)(cVar15 + 0x9fU) < 0x1a),
                                                   CONCAT13(-((byte)(cVar14 + 0x9fU) < 0x1a),
                                                            CONCAT12(-((byte)(cVar13 + 0x9fU) < 0x1a
                                                                      ),CONCAT11(-((byte)(cVar12 + 
                                                  0x9fU) < 0x1a),
                                                  -((byte)((char)uVar11 + 0x9fU) < 0x1a)))))))) &
               0xe0e0e0e0e0e0e0e0;
      *puVar9 = CONCAT17(cVar18 + (char)(uVar28 >> 0x38),
                         CONCAT16(cVar17 + (char)(uVar28 >> 0x30),
                                  CONCAT15(cVar16 + (char)(uVar28 >> 0x28),
                                           CONCAT14(cVar15 + (char)(uVar28 >> 0x20),
                                                    CONCAT13(cVar14 + (char)(uVar28 >> 0x18),
                                                             CONCAT12(cVar13 + (char)(uVar28 >> 0x10
                                                                                     ),
                                                                      CONCAT11(cVar12 + (char)(
                                                  uVar28 >> 8),(char)uVar11 + (char)uVar28)))))));
      puVar9 = puVar9 + 1;
      puVar10 = puVar10 + 1;
    } while (lVar5 != 0);
    if (uVar1 == uVar7) {
      return;
    }
  }
LAB_18000123c:
  lVar5 = uVar3 - uVar7;
  pbVar6 = (byte *)(param_1 + uVar7);
  pbVar8 = (byte *)(param_2 + uVar7);
  do {
    bVar4 = *pbVar8;
    bVar2 = bVar4 - 0x20;
    if (0x19 < bVar4 - 0x61) {
      bVar2 = bVar4;
    }
    lVar5 = lVar5 + -1;
    *pbVar6 = bVar2;
    pbVar6 = pbVar6 + 1;
    pbVar8 = pbVar8 + 1;
  } while (lVar5 != 0);
  return;
}

