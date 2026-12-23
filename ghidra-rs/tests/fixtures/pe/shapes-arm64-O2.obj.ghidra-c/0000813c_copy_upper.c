
void copy_upper(longlong param_1,char *param_2)

{
  ulonglong uVar1;
  byte bVar2;
  ulonglong uVar3;
  byte bVar4;
  size_t sVar5;
  byte *pbVar6;
  ulonglong uVar7;
  byte *pbVar8;
  longlong lVar9;
  undefined8 *puVar10;
  char *pcVar11;
  char cVar13;
  char cVar14;
  char cVar15;
  char cVar16;
  char cVar17;
  char cVar18;
  undefined8 uVar12;
  char cVar19;
  char cVar21;
  char cVar22;
  char cVar23;
  char cVar24;
  char cVar25;
  char cVar26;
  undefined8 uVar20;
  char cVar27;
  char cVar30;
  char cVar31;
  char cVar32;
  char cVar33;
  char cVar34;
  char cVar35;
  undefined8 uVar28;
  char cVar36;
  ulonglong uVar29;
  char cVar38;
  char cVar39;
  char cVar40;
  char cVar41;
  char cVar42;
  char cVar43;
  undefined8 uVar37;
  char cVar44;
  
  sVar5 = strlen(param_2);
  uVar1 = (ulonglong)sVar5 + 1;
  uVar7 = 0;
  uVar3 = 1;
  if (1 < uVar1) {
    uVar3 = (ulonglong)sVar5 + 1;
  }
  if ((7 < uVar1) && (0x1f < (ulonglong)(param_1 - (longlong)param_2))) {
    if (uVar1 < 0x20) {
      uVar29 = 0;
    }
    else {
      uVar7 = uVar3 & 0xffffffffffffffe0;
      puVar10 = (undefined8 *)(param_1 + 0x10);
      pcVar11 = param_2 + 0x10;
      uVar29 = uVar3 & 0xffffffffffffffe0;
      do {
        uVar20 = *(undefined8 *)(pcVar11 + -8);
        uVar12 = *(undefined8 *)(pcVar11 + -0x10);
        uVar37 = *(undefined8 *)(pcVar11 + 8);
        uVar28 = *(undefined8 *)pcVar11;
        uVar29 = uVar29 - 0x20;
        pcVar11 = pcVar11 + 0x20;
        cVar13 = (char)((ulonglong)uVar12 >> 8);
        cVar14 = (char)((ulonglong)uVar12 >> 0x10);
        cVar15 = (char)((ulonglong)uVar12 >> 0x18);
        cVar16 = (char)((ulonglong)uVar12 >> 0x20);
        cVar17 = (char)((ulonglong)uVar12 >> 0x28);
        cVar18 = (char)((ulonglong)uVar12 >> 0x30);
        cVar19 = (char)((ulonglong)uVar12 >> 0x38);
        cVar21 = (char)((ulonglong)uVar20 >> 8);
        cVar22 = (char)((ulonglong)uVar20 >> 0x10);
        cVar23 = (char)((ulonglong)uVar20 >> 0x18);
        cVar24 = (char)((ulonglong)uVar20 >> 0x20);
        cVar25 = (char)((ulonglong)uVar20 >> 0x28);
        cVar26 = (char)((ulonglong)uVar20 >> 0x30);
        cVar27 = (char)((ulonglong)uVar20 >> 0x38);
        cVar30 = (char)((ulonglong)uVar28 >> 8);
        cVar31 = (char)((ulonglong)uVar28 >> 0x10);
        cVar32 = (char)((ulonglong)uVar28 >> 0x18);
        cVar33 = (char)((ulonglong)uVar28 >> 0x20);
        cVar34 = (char)((ulonglong)uVar28 >> 0x28);
        cVar35 = (char)((ulonglong)uVar28 >> 0x30);
        cVar36 = (char)((ulonglong)uVar28 >> 0x38);
        cVar38 = (char)((ulonglong)uVar37 >> 8);
        cVar39 = (char)((ulonglong)uVar37 >> 0x10);
        cVar40 = (char)((ulonglong)uVar37 >> 0x18);
        cVar41 = (char)((ulonglong)uVar37 >> 0x20);
        cVar42 = (char)((ulonglong)uVar37 >> 0x28);
        cVar43 = (char)((ulonglong)uVar37 >> 0x30);
        cVar44 = (char)((ulonglong)uVar37 >> 0x38);
        puVar10[-1] = CONCAT17(cVar27 + (-((byte)(cVar27 + 0x9fU) < 0x1a) & 0xe0U),
                               CONCAT16(cVar26 + (-((byte)(cVar26 + 0x9fU) < 0x1a) & 0xe0U),
                                        CONCAT15(cVar25 + (-((byte)(cVar25 + 0x9fU) < 0x1a) & 0xe0U)
                                                 ,CONCAT14(cVar24 + (-((byte)(cVar24 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           CONCAT13(cVar23 + (-((byte)(cVar23 + 
                                                  0x9fU) < 0x1a) & 0xe0U),
                                                  CONCAT12(cVar22 + (-((byte)(cVar22 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           CONCAT11(cVar21 + (-((byte)(cVar21 + 
                                                  0x9fU) < 0x1a) & 0xe0U),
                                                  (char)uVar20 +
                                                  (-((byte)((char)uVar20 + 0x9fU) < 0x1a) & 0xe0U)))
                                                  )))));
        puVar10[-2] = CONCAT17(cVar19 + (-((byte)(cVar19 + 0x9fU) < 0x1a) & 0xe0U),
                               CONCAT16(cVar18 + (-((byte)(cVar18 + 0x9fU) < 0x1a) & 0xe0U),
                                        CONCAT15(cVar17 + (-((byte)(cVar17 + 0x9fU) < 0x1a) & 0xe0U)
                                                 ,CONCAT14(cVar16 + (-((byte)(cVar16 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           CONCAT13(cVar15 + (-((byte)(cVar15 + 
                                                  0x9fU) < 0x1a) & 0xe0U),
                                                  CONCAT12(cVar14 + (-((byte)(cVar14 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           CONCAT11(cVar13 + (-((byte)(cVar13 + 
                                                  0x9fU) < 0x1a) & 0xe0U),
                                                  (char)uVar12 +
                                                  (-((byte)((char)uVar12 + 0x9fU) < 0x1a) & 0xe0U)))
                                                  )))));
        puVar10[1] = CONCAT17(cVar44 + (-((byte)(cVar44 + 0x9fU) < 0x1a) & 0xe0U),
                              CONCAT16(cVar43 + (-((byte)(cVar43 + 0x9fU) < 0x1a) & 0xe0U),
                                       CONCAT15(cVar42 + (-((byte)(cVar42 + 0x9fU) < 0x1a) & 0xe0U),
                                                CONCAT14(cVar41 + (-((byte)(cVar41 + 0x9fU) < 0x1a)
                                                                  & 0xe0U),
                                                         CONCAT13(cVar40 + (-((byte)(cVar40 + 0x9fU)
                                                                             < 0x1a) & 0xe0U),
                                                                  CONCAT12(cVar39 + (-((byte)(cVar39
                                                                                             + 0x9fU
                                                  ) < 0x1a) & 0xe0U),
                                                  CONCAT11(cVar38 + (-((byte)(cVar38 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           (char)uVar37 +
                                                           (-((byte)((char)uVar37 + 0x9fU) < 0x1a) &
                                                           0xe0U))))))));
        *puVar10 = CONCAT17(cVar36 + (-((byte)(cVar36 + 0x9fU) < 0x1a) & 0xe0U),
                            CONCAT16(cVar35 + (-((byte)(cVar35 + 0x9fU) < 0x1a) & 0xe0U),
                                     CONCAT15(cVar34 + (-((byte)(cVar34 + 0x9fU) < 0x1a) & 0xe0U),
                                              CONCAT14(cVar33 + (-((byte)(cVar33 + 0x9fU) < 0x1a) &
                                                                0xe0U),
                                                       CONCAT13(cVar32 + (-((byte)(cVar32 + 0x9fU) <
                                                                           0x1a) & 0xe0U),
                                                                CONCAT12(cVar31 + (-((byte)(cVar31 +
                                                                                           0x9fU) <
                                                                                    0x1a) & 0xe0U),
                                                                         CONCAT11(cVar30 + (-((byte)
                                                  (cVar30 + 0x9fU) < 0x1a) & 0xe0U),
                                                  (char)uVar28 +
                                                  (-((byte)((char)uVar28 + 0x9fU) < 0x1a) & 0xe0U)))
                                                  )))));
        puVar10 = puVar10 + 4;
      } while (uVar29 != 0);
      if (uVar1 == uVar7) {
        return;
      }
      uVar29 = uVar7;
      if ((uVar3 & 0x18) == 0) goto LAB_0000823c;
    }
    uVar7 = uVar3 & 0xfffffffffffffff8;
    lVar9 = uVar29 - uVar7;
    puVar10 = (undefined8 *)(param_1 + uVar29);
    pcVar11 = param_2 + uVar29;
    do {
      uVar12 = *(undefined8 *)pcVar11;
      lVar9 = lVar9 + 8;
      cVar13 = (char)((ulonglong)uVar12 >> 8);
      cVar14 = (char)((ulonglong)uVar12 >> 0x10);
      cVar15 = (char)((ulonglong)uVar12 >> 0x18);
      cVar16 = (char)((ulonglong)uVar12 >> 0x20);
      cVar17 = (char)((ulonglong)uVar12 >> 0x28);
      cVar18 = (char)((ulonglong)uVar12 >> 0x30);
      cVar19 = (char)((ulonglong)uVar12 >> 0x38);
      uVar29 = CONCAT17(-((byte)(cVar19 + 0x9fU) < 0x1a),
                        CONCAT16(-((byte)(cVar18 + 0x9fU) < 0x1a),
                                 CONCAT15(-((byte)(cVar17 + 0x9fU) < 0x1a),
                                          CONCAT14(-((byte)(cVar16 + 0x9fU) < 0x1a),
                                                   CONCAT13(-((byte)(cVar15 + 0x9fU) < 0x1a),
                                                            CONCAT12(-((byte)(cVar14 + 0x9fU) < 0x1a
                                                                      ),CONCAT11(-((byte)(cVar13 + 
                                                  0x9fU) < 0x1a),
                                                  -((byte)((char)uVar12 + 0x9fU) < 0x1a)))))))) &
               0xe0e0e0e0e0e0e0e0;
      *puVar10 = CONCAT17(cVar19 + (char)(uVar29 >> 0x38),
                          CONCAT16(cVar18 + (char)(uVar29 >> 0x30),
                                   CONCAT15(cVar17 + (char)(uVar29 >> 0x28),
                                            CONCAT14(cVar16 + (char)(uVar29 >> 0x20),
                                                     CONCAT13(cVar15 + (char)(uVar29 >> 0x18),
                                                              CONCAT12(cVar14 + (char)(uVar29 >>
                                                                                      0x10),
                                                                       CONCAT11(cVar13 + (char)(
                                                  uVar29 >> 8),(char)uVar12 + (char)uVar29)))))));
      puVar10 = puVar10 + 1;
      pcVar11 = pcVar11 + 8;
    } while (lVar9 != 0);
    if (uVar1 == uVar7) {
      return;
    }
  }
LAB_0000823c:
  lVar9 = uVar3 - uVar7;
  pbVar6 = (byte *)(param_1 + uVar7);
  pbVar8 = (byte *)(param_2 + uVar7);
  do {
    bVar4 = *pbVar8;
    bVar2 = bVar4 - 0x20;
    if (0x19 < bVar4 - 0x61) {
      bVar2 = bVar4;
    }
    lVar9 = lVar9 + -1;
    *pbVar6 = bVar2;
    pbVar6 = pbVar6 + 1;
    pbVar8 = pbVar8 + 1;
  } while (lVar9 != 0);
  return;
}

