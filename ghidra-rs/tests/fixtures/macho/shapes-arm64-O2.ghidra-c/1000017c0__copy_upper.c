
void _copy_upper(long param_1,char *param_2)

{
  ulong uVar1;
  byte bVar2;
  ulong uVar3;
  byte bVar4;
  size_t sVar5;
  ulong uVar6;
  byte *pbVar7;
  byte *pbVar8;
  long lVar9;
  char *pcVar10;
  undefined8 *puVar11;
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
  ulong uVar29;
  char cVar38;
  char cVar39;
  char cVar40;
  char cVar41;
  char cVar42;
  char cVar43;
  undefined8 uVar37;
  char cVar44;
  char cVar46;
  char cVar47;
  char cVar48;
  char cVar49;
  char cVar50;
  char cVar51;
  undefined8 uVar45;
  char cVar52;
  char cVar54;
  char cVar55;
  char cVar56;
  char cVar57;
  char cVar58;
  char cVar59;
  undefined8 uVar53;
  char cVar60;
  char cVar62;
  char cVar63;
  char cVar64;
  char cVar65;
  char cVar66;
  char cVar67;
  undefined8 uVar61;
  char cVar68;
  char cVar70;
  char cVar71;
  char cVar72;
  char cVar73;
  char cVar74;
  char cVar75;
  undefined8 uVar69;
  char cVar76;
  
  sVar5 = _strlen(param_2);
  uVar6 = 0;
  uVar1 = sVar5 + 1;
  uVar3 = 1;
  if (1 < uVar1) {
    uVar3 = sVar5 + 1;
  }
  if ((7 < uVar1) && (0x3f < (ulong)(param_1 - (long)param_2))) {
    if (uVar1 < 0x40) {
      uVar29 = 0;
    }
    else {
      uVar6 = uVar3 & 0xffffffffffffffc0;
      uVar29 = uVar3 & 0xffffffffffffffc0;
      pcVar10 = param_2 + 0x20;
      puVar11 = (undefined8 *)(param_1 + 0x20);
      do {
        uVar20 = *(undefined8 *)(pcVar10 + -0x18);
        uVar12 = *(undefined8 *)(pcVar10 + -0x20);
        uVar37 = *(undefined8 *)(pcVar10 + -8);
        uVar28 = *(undefined8 *)(pcVar10 + -0x10);
        uVar53 = *(undefined8 *)(pcVar10 + 8);
        uVar45 = *(undefined8 *)pcVar10;
        uVar69 = *(undefined8 *)(pcVar10 + 0x18);
        uVar61 = *(undefined8 *)(pcVar10 + 0x10);
        cVar13 = (char)((ulong)uVar12 >> 8);
        cVar14 = (char)((ulong)uVar12 >> 0x10);
        cVar15 = (char)((ulong)uVar12 >> 0x18);
        cVar16 = (char)((ulong)uVar12 >> 0x20);
        cVar17 = (char)((ulong)uVar12 >> 0x28);
        cVar18 = (char)((ulong)uVar12 >> 0x30);
        cVar19 = (char)((ulong)uVar12 >> 0x38);
        cVar21 = (char)((ulong)uVar20 >> 8);
        cVar22 = (char)((ulong)uVar20 >> 0x10);
        cVar23 = (char)((ulong)uVar20 >> 0x18);
        cVar24 = (char)((ulong)uVar20 >> 0x20);
        cVar25 = (char)((ulong)uVar20 >> 0x28);
        cVar26 = (char)((ulong)uVar20 >> 0x30);
        cVar27 = (char)((ulong)uVar20 >> 0x38);
        cVar30 = (char)((ulong)uVar28 >> 8);
        cVar31 = (char)((ulong)uVar28 >> 0x10);
        cVar32 = (char)((ulong)uVar28 >> 0x18);
        cVar33 = (char)((ulong)uVar28 >> 0x20);
        cVar34 = (char)((ulong)uVar28 >> 0x28);
        cVar35 = (char)((ulong)uVar28 >> 0x30);
        cVar36 = (char)((ulong)uVar28 >> 0x38);
        cVar38 = (char)((ulong)uVar37 >> 8);
        cVar39 = (char)((ulong)uVar37 >> 0x10);
        cVar40 = (char)((ulong)uVar37 >> 0x18);
        cVar41 = (char)((ulong)uVar37 >> 0x20);
        cVar42 = (char)((ulong)uVar37 >> 0x28);
        cVar43 = (char)((ulong)uVar37 >> 0x30);
        cVar44 = (char)((ulong)uVar37 >> 0x38);
        cVar46 = (char)((ulong)uVar45 >> 8);
        cVar47 = (char)((ulong)uVar45 >> 0x10);
        cVar48 = (char)((ulong)uVar45 >> 0x18);
        cVar49 = (char)((ulong)uVar45 >> 0x20);
        cVar50 = (char)((ulong)uVar45 >> 0x28);
        cVar51 = (char)((ulong)uVar45 >> 0x30);
        cVar52 = (char)((ulong)uVar45 >> 0x38);
        cVar54 = (char)((ulong)uVar53 >> 8);
        cVar55 = (char)((ulong)uVar53 >> 0x10);
        cVar56 = (char)((ulong)uVar53 >> 0x18);
        cVar57 = (char)((ulong)uVar53 >> 0x20);
        cVar58 = (char)((ulong)uVar53 >> 0x28);
        cVar59 = (char)((ulong)uVar53 >> 0x30);
        cVar60 = (char)((ulong)uVar53 >> 0x38);
        cVar62 = (char)((ulong)uVar61 >> 8);
        cVar63 = (char)((ulong)uVar61 >> 0x10);
        cVar64 = (char)((ulong)uVar61 >> 0x18);
        cVar65 = (char)((ulong)uVar61 >> 0x20);
        cVar66 = (char)((ulong)uVar61 >> 0x28);
        cVar67 = (char)((ulong)uVar61 >> 0x30);
        cVar68 = (char)((ulong)uVar61 >> 0x38);
        cVar70 = (char)((ulong)uVar69 >> 8);
        cVar71 = (char)((ulong)uVar69 >> 0x10);
        cVar72 = (char)((ulong)uVar69 >> 0x18);
        cVar73 = (char)((ulong)uVar69 >> 0x20);
        cVar74 = (char)((ulong)uVar69 >> 0x28);
        cVar75 = (char)((ulong)uVar69 >> 0x30);
        cVar76 = (char)((ulong)uVar69 >> 0x38);
        puVar11[-3] = CONCAT17(cVar27 + (-((byte)(cVar27 + 0x9fU) < 0x1a) & 0xe0U),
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
        puVar11[-4] = CONCAT17(cVar19 + (-((byte)(cVar19 + 0x9fU) < 0x1a) & 0xe0U),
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
        puVar11[-1] = CONCAT17(cVar44 + (-((byte)(cVar44 + 0x9fU) < 0x1a) & 0xe0U),
                               CONCAT16(cVar43 + (-((byte)(cVar43 + 0x9fU) < 0x1a) & 0xe0U),
                                        CONCAT15(cVar42 + (-((byte)(cVar42 + 0x9fU) < 0x1a) & 0xe0U)
                                                 ,CONCAT14(cVar41 + (-((byte)(cVar41 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           CONCAT13(cVar40 + (-((byte)(cVar40 + 
                                                  0x9fU) < 0x1a) & 0xe0U),
                                                  CONCAT12(cVar39 + (-((byte)(cVar39 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           CONCAT11(cVar38 + (-((byte)(cVar38 + 
                                                  0x9fU) < 0x1a) & 0xe0U),
                                                  (char)uVar37 +
                                                  (-((byte)((char)uVar37 + 0x9fU) < 0x1a) & 0xe0U)))
                                                  )))));
        puVar11[-2] = CONCAT17(cVar36 + (-((byte)(cVar36 + 0x9fU) < 0x1a) & 0xe0U),
                               CONCAT16(cVar35 + (-((byte)(cVar35 + 0x9fU) < 0x1a) & 0xe0U),
                                        CONCAT15(cVar34 + (-((byte)(cVar34 + 0x9fU) < 0x1a) & 0xe0U)
                                                 ,CONCAT14(cVar33 + (-((byte)(cVar33 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           CONCAT13(cVar32 + (-((byte)(cVar32 + 
                                                  0x9fU) < 0x1a) & 0xe0U),
                                                  CONCAT12(cVar31 + (-((byte)(cVar31 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           CONCAT11(cVar30 + (-((byte)(cVar30 + 
                                                  0x9fU) < 0x1a) & 0xe0U),
                                                  (char)uVar28 +
                                                  (-((byte)((char)uVar28 + 0x9fU) < 0x1a) & 0xe0U)))
                                                  )))));
        puVar11[1] = CONCAT17(cVar60 + (-((byte)(cVar60 + 0x9fU) < 0x1a) & 0xe0U),
                              CONCAT16(cVar59 + (-((byte)(cVar59 + 0x9fU) < 0x1a) & 0xe0U),
                                       CONCAT15(cVar58 + (-((byte)(cVar58 + 0x9fU) < 0x1a) & 0xe0U),
                                                CONCAT14(cVar57 + (-((byte)(cVar57 + 0x9fU) < 0x1a)
                                                                  & 0xe0U),
                                                         CONCAT13(cVar56 + (-((byte)(cVar56 + 0x9fU)
                                                                             < 0x1a) & 0xe0U),
                                                                  CONCAT12(cVar55 + (-((byte)(cVar55
                                                                                             + 0x9fU
                                                  ) < 0x1a) & 0xe0U),
                                                  CONCAT11(cVar54 + (-((byte)(cVar54 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           (char)uVar53 +
                                                           (-((byte)((char)uVar53 + 0x9fU) < 0x1a) &
                                                           0xe0U))))))));
        *puVar11 = CONCAT17(cVar52 + (-((byte)(cVar52 + 0x9fU) < 0x1a) & 0xe0U),
                            CONCAT16(cVar51 + (-((byte)(cVar51 + 0x9fU) < 0x1a) & 0xe0U),
                                     CONCAT15(cVar50 + (-((byte)(cVar50 + 0x9fU) < 0x1a) & 0xe0U),
                                              CONCAT14(cVar49 + (-((byte)(cVar49 + 0x9fU) < 0x1a) &
                                                                0xe0U),
                                                       CONCAT13(cVar48 + (-((byte)(cVar48 + 0x9fU) <
                                                                           0x1a) & 0xe0U),
                                                                CONCAT12(cVar47 + (-((byte)(cVar47 +
                                                                                           0x9fU) <
                                                                                    0x1a) & 0xe0U),
                                                                         CONCAT11(cVar46 + (-((byte)
                                                  (cVar46 + 0x9fU) < 0x1a) & 0xe0U),
                                                  (char)uVar45 +
                                                  (-((byte)((char)uVar45 + 0x9fU) < 0x1a) & 0xe0U)))
                                                  )))));
        puVar11[3] = CONCAT17(cVar76 + (-((byte)(cVar76 + 0x9fU) < 0x1a) & 0xe0U),
                              CONCAT16(cVar75 + (-((byte)(cVar75 + 0x9fU) < 0x1a) & 0xe0U),
                                       CONCAT15(cVar74 + (-((byte)(cVar74 + 0x9fU) < 0x1a) & 0xe0U),
                                                CONCAT14(cVar73 + (-((byte)(cVar73 + 0x9fU) < 0x1a)
                                                                  & 0xe0U),
                                                         CONCAT13(cVar72 + (-((byte)(cVar72 + 0x9fU)
                                                                             < 0x1a) & 0xe0U),
                                                                  CONCAT12(cVar71 + (-((byte)(cVar71
                                                                                             + 0x9fU
                                                  ) < 0x1a) & 0xe0U),
                                                  CONCAT11(cVar70 + (-((byte)(cVar70 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           (char)uVar69 +
                                                           (-((byte)((char)uVar69 + 0x9fU) < 0x1a) &
                                                           0xe0U))))))));
        puVar11[2] = CONCAT17(cVar68 + (-((byte)(cVar68 + 0x9fU) < 0x1a) & 0xe0U),
                              CONCAT16(cVar67 + (-((byte)(cVar67 + 0x9fU) < 0x1a) & 0xe0U),
                                       CONCAT15(cVar66 + (-((byte)(cVar66 + 0x9fU) < 0x1a) & 0xe0U),
                                                CONCAT14(cVar65 + (-((byte)(cVar65 + 0x9fU) < 0x1a)
                                                                  & 0xe0U),
                                                         CONCAT13(cVar64 + (-((byte)(cVar64 + 0x9fU)
                                                                             < 0x1a) & 0xe0U),
                                                                  CONCAT12(cVar63 + (-((byte)(cVar63
                                                                                             + 0x9fU
                                                  ) < 0x1a) & 0xe0U),
                                                  CONCAT11(cVar62 + (-((byte)(cVar62 + 0x9fU) < 0x1a
                                                                      ) & 0xe0U),
                                                           (char)uVar61 +
                                                           (-((byte)((char)uVar61 + 0x9fU) < 0x1a) &
                                                           0xe0U))))))));
        uVar29 = uVar29 - 0x40;
        pcVar10 = pcVar10 + 0x40;
        puVar11 = puVar11 + 8;
      } while (uVar29 != 0);
      if (uVar1 == uVar6) {
        return;
      }
      uVar29 = uVar6;
      if ((uVar3 & 0x38) == 0) goto LAB_1000018e0;
    }
    uVar6 = uVar3 & 0xfffffffffffffff8;
    lVar9 = uVar29 - uVar6;
    puVar11 = (undefined8 *)(param_1 + uVar29);
    pcVar10 = param_2 + uVar29;
    do {
      uVar12 = *(undefined8 *)pcVar10;
      cVar13 = (char)((ulong)uVar12 >> 8);
      cVar14 = (char)((ulong)uVar12 >> 0x10);
      cVar15 = (char)((ulong)uVar12 >> 0x18);
      cVar16 = (char)((ulong)uVar12 >> 0x20);
      cVar17 = (char)((ulong)uVar12 >> 0x28);
      cVar18 = (char)((ulong)uVar12 >> 0x30);
      cVar19 = (char)((ulong)uVar12 >> 0x38);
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
      *puVar11 = CONCAT17(cVar19 + (char)(uVar29 >> 0x38),
                          CONCAT16(cVar18 + (char)(uVar29 >> 0x30),
                                   CONCAT15(cVar17 + (char)(uVar29 >> 0x28),
                                            CONCAT14(cVar16 + (char)(uVar29 >> 0x20),
                                                     CONCAT13(cVar15 + (char)(uVar29 >> 0x18),
                                                              CONCAT12(cVar14 + (char)(uVar29 >>
                                                                                      0x10),
                                                                       CONCAT11(cVar13 + (char)(
                                                  uVar29 >> 8),(char)uVar12 + (char)uVar29)))))));
      lVar9 = lVar9 + 8;
      puVar11 = puVar11 + 1;
      pcVar10 = pcVar10 + 8;
    } while (lVar9 != 0);
    if (uVar1 == uVar6) {
      return;
    }
  }
LAB_1000018e0:
  lVar9 = uVar3 - uVar6;
  pbVar7 = (byte *)(param_2 + uVar6);
  pbVar8 = (byte *)(param_1 + uVar6);
  do {
    bVar4 = *pbVar7;
    bVar2 = bVar4 - 0x20;
    if (0x19 < bVar4 - 0x61) {
      bVar2 = bVar4;
    }
    *pbVar8 = bVar2;
    lVar9 = lVar9 + -1;
    pbVar7 = pbVar7 + 1;
    pbVar8 = pbVar8 + 1;
  } while (lVar9 != 0);
  return;
}

