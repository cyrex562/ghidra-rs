
void copy_upper(longlong param_1,longlong param_2)

{
  ulonglong uVar1;
  char *pcVar2;
  char *pcVar3;
  undefined8 uVar4;
  char cVar5;
  char cVar6;
  char cVar7;
  char cVar8;
  char cVar9;
  char cVar10;
  char cVar11;
  char cVar12;
  char cVar13;
  char cVar14;
  char cVar15;
  char cVar16;
  char cVar17;
  char cVar18;
  char cVar19;
  char cVar20;
  char cVar21;
  char cVar22;
  char cVar23;
  char cVar24;
  char cVar25;
  char cVar26;
  char cVar27;
  char cVar28;
  char cVar29;
  longlong lVar30;
  ulonglong uVar31;
  ulonglong uVar32;
  ulonglong uVar33;
  byte bVar34;
  char cVar36;
  byte bVar35;
  char cVar38;
  byte bVar37;
  char cVar40;
  byte bVar39;
  char cVar42;
  byte bVar41;
  char cVar44;
  byte bVar43;
  char cVar46;
  byte bVar45;
  byte bVar47;
  byte bVar48;
  byte bVar49;
  byte bVar50;
  byte bVar51;
  byte bVar52;
  byte bVar53;
  byte bVar54;
  byte bVar55;
  byte bVar56;
  byte bVar57;
  byte bVar58;
  byte bVar59;
  byte bVar60;
  byte bVar61;
  byte bVar62;
  byte bVar63;
  byte bVar64;
  byte bVar65;
  byte bVar66;
  byte bVar67;
  byte bVar68;
  byte bVar69;
  byte bVar70;
  byte bVar71;
  
                    /* 0x11a0  6  copy_upper */
  lVar30 = FUN_180002880(param_2);
  uVar1 = lVar30 + 1;
  uVar31 = lVar30 + 1 + (ulonglong)(lVar30 == -1);
  if ((ulonglong)(param_1 - param_2) < 0x20 || uVar1 < 8) {
    uVar32 = 0;
  }
  else {
    if (uVar1 < 0x20) {
      uVar33 = 0;
    }
    else {
      uVar32 = uVar31 & 0xffffffffffffffe0;
      uVar33 = 0;
      do {
        pcVar2 = (char *)(param_2 + uVar33);
        cVar5 = pcVar2[1];
        cVar36 = pcVar2[2];
        cVar38 = pcVar2[3];
        cVar40 = pcVar2[4];
        cVar42 = pcVar2[5];
        cVar44 = pcVar2[6];
        cVar46 = pcVar2[7];
        cVar6 = pcVar2[8];
        cVar7 = pcVar2[9];
        cVar8 = pcVar2[10];
        cVar9 = pcVar2[0xb];
        cVar10 = pcVar2[0xc];
        cVar11 = pcVar2[0xd];
        cVar12 = pcVar2[0xe];
        cVar13 = pcVar2[0xf];
        pcVar3 = (char *)(param_2 + 0x10 + uVar33);
        cVar14 = *pcVar3;
        cVar15 = pcVar3[1];
        cVar16 = pcVar3[2];
        cVar17 = pcVar3[3];
        cVar18 = pcVar3[4];
        cVar19 = pcVar3[5];
        cVar20 = pcVar3[6];
        cVar21 = pcVar3[7];
        cVar22 = pcVar3[8];
        cVar23 = pcVar3[9];
        cVar24 = pcVar3[10];
        cVar25 = pcVar3[0xb];
        cVar26 = pcVar3[0xc];
        cVar27 = pcVar3[0xd];
        cVar28 = pcVar3[0xe];
        cVar29 = pcVar3[0xf];
        bVar34 = *pcVar2 + 0x9f;
        bVar35 = cVar5 + 0x9f;
        bVar37 = cVar36 + 0x9f;
        bVar39 = cVar38 + 0x9f;
        bVar41 = cVar40 + 0x9f;
        bVar43 = cVar42 + 0x9f;
        bVar45 = cVar44 + 0x9f;
        bVar47 = cVar46 + 0x9f;
        bVar48 = cVar6 + 0x9f;
        bVar49 = cVar7 + 0x9f;
        bVar50 = cVar8 + 0x9f;
        bVar51 = cVar9 + 0x9f;
        bVar52 = cVar10 + 0x9f;
        bVar53 = cVar11 + 0x9f;
        bVar54 = cVar12 + 0x9f;
        bVar55 = cVar13 + 0x9f;
        bVar56 = cVar14 + 0x9f;
        bVar57 = cVar15 + 0x9f;
        bVar58 = cVar16 + 0x9f;
        bVar59 = cVar17 + 0x9f;
        bVar60 = cVar18 + 0x9f;
        bVar61 = cVar19 + 0x9f;
        bVar62 = cVar20 + 0x9f;
        bVar63 = cVar21 + 0x9f;
        bVar64 = cVar22 + 0x9f;
        bVar65 = cVar23 + 0x9f;
        bVar66 = cVar24 + 0x9f;
        bVar67 = cVar25 + 0x9f;
        bVar68 = cVar26 + 0x9f;
        bVar69 = cVar27 + 0x9f;
        bVar70 = cVar28 + 0x9f;
        bVar71 = cVar29 + 0x9f;
        pcVar3 = (char *)(param_1 + uVar33);
        *pcVar3 = (-((byte)((0x19 < bVar34) * '\x19' | (0x19 >= bVar34) * bVar34) == bVar34) & 0xe0U
                  ) + *pcVar2;
        pcVar3[1] = (-((byte)((0x19 < bVar35) * '\x19' | (0x19 >= bVar35) * bVar35) == bVar35) &
                    0xe0U) + cVar5;
        pcVar3[2] = (-((byte)((0x19 < bVar37) * '\x19' | (0x19 >= bVar37) * bVar37) == bVar37) &
                    0xe0U) + cVar36;
        pcVar3[3] = (-((byte)((0x19 < bVar39) * '\x19' | (0x19 >= bVar39) * bVar39) == bVar39) &
                    0xe0U) + cVar38;
        pcVar3[4] = (-((byte)((0x19 < bVar41) * '\x19' | (0x19 >= bVar41) * bVar41) == bVar41) &
                    0xe0U) + cVar40;
        pcVar3[5] = (-((byte)((0x19 < bVar43) * '\x19' | (0x19 >= bVar43) * bVar43) == bVar43) &
                    0xe0U) + cVar42;
        pcVar3[6] = (-((byte)((0x19 < bVar45) * '\x19' | (0x19 >= bVar45) * bVar45) == bVar45) &
                    0xe0U) + cVar44;
        pcVar3[7] = (-((byte)((0x19 < bVar47) * '\x19' | (0x19 >= bVar47) * bVar47) == bVar47) &
                    0xe0U) + cVar46;
        pcVar3[8] = (-((byte)((0x19 < bVar48) * '\x19' | (0x19 >= bVar48) * bVar48) == bVar48) &
                    0xe0U) + cVar6;
        pcVar3[9] = (-((byte)((0x19 < bVar49) * '\x19' | (0x19 >= bVar49) * bVar49) == bVar49) &
                    0xe0U) + cVar7;
        pcVar3[10] = (-((byte)((0x19 < bVar50) * '\x19' | (0x19 >= bVar50) * bVar50) == bVar50) &
                     0xe0U) + cVar8;
        pcVar3[0xb] = (-((byte)((0x19 < bVar51) * '\x19' | (0x19 >= bVar51) * bVar51) == bVar51) &
                      0xe0U) + cVar9;
        pcVar3[0xc] = (-((byte)((0x19 < bVar52) * '\x19' | (0x19 >= bVar52) * bVar52) == bVar52) &
                      0xe0U) + cVar10;
        pcVar3[0xd] = (-((byte)((0x19 < bVar53) * '\x19' | (0x19 >= bVar53) * bVar53) == bVar53) &
                      0xe0U) + cVar11;
        pcVar3[0xe] = (-((byte)((0x19 < bVar54) * '\x19' | (0x19 >= bVar54) * bVar54) == bVar54) &
                      0xe0U) + cVar12;
        pcVar3[0xf] = (-((byte)((0x19 < bVar55) * '\x19' | (0x19 >= bVar55) * bVar55) == bVar55) &
                      0xe0U) + cVar13;
        pcVar2 = (char *)(param_1 + 0x10 + uVar33);
        *pcVar2 = (-((byte)((0x19 < bVar56) * '\x19' | (0x19 >= bVar56) * bVar56) == bVar56) & 0xe0U
                  ) + cVar14;
        pcVar2[1] = (-((byte)((0x19 < bVar57) * '\x19' | (0x19 >= bVar57) * bVar57) == bVar57) &
                    0xe0U) + cVar15;
        pcVar2[2] = (-((byte)((0x19 < bVar58) * '\x19' | (0x19 >= bVar58) * bVar58) == bVar58) &
                    0xe0U) + cVar16;
        pcVar2[3] = (-((byte)((0x19 < bVar59) * '\x19' | (0x19 >= bVar59) * bVar59) == bVar59) &
                    0xe0U) + cVar17;
        pcVar2[4] = (-((byte)((0x19 < bVar60) * '\x19' | (0x19 >= bVar60) * bVar60) == bVar60) &
                    0xe0U) + cVar18;
        pcVar2[5] = (-((byte)((0x19 < bVar61) * '\x19' | (0x19 >= bVar61) * bVar61) == bVar61) &
                    0xe0U) + cVar19;
        pcVar2[6] = (-((byte)((0x19 < bVar62) * '\x19' | (0x19 >= bVar62) * bVar62) == bVar62) &
                    0xe0U) + cVar20;
        pcVar2[7] = (-((byte)((0x19 < bVar63) * '\x19' | (0x19 >= bVar63) * bVar63) == bVar63) &
                    0xe0U) + cVar21;
        pcVar2[8] = (-((byte)((0x19 < bVar64) * '\x19' | (0x19 >= bVar64) * bVar64) == bVar64) &
                    0xe0U) + cVar22;
        pcVar2[9] = (-((byte)((0x19 < bVar65) * '\x19' | (0x19 >= bVar65) * bVar65) == bVar65) &
                    0xe0U) + cVar23;
        pcVar2[10] = (-((byte)((0x19 < bVar66) * '\x19' | (0x19 >= bVar66) * bVar66) == bVar66) &
                     0xe0U) + cVar24;
        pcVar2[0xb] = (-((byte)((0x19 < bVar67) * '\x19' | (0x19 >= bVar67) * bVar67) == bVar67) &
                      0xe0U) + cVar25;
        pcVar2[0xc] = (-((byte)((0x19 < bVar68) * '\x19' | (0x19 >= bVar68) * bVar68) == bVar68) &
                      0xe0U) + cVar26;
        pcVar2[0xd] = (-((byte)((0x19 < bVar69) * '\x19' | (0x19 >= bVar69) * bVar69) == bVar69) &
                      0xe0U) + cVar27;
        pcVar2[0xe] = (-((byte)((0x19 < bVar70) * '\x19' | (0x19 >= bVar70) * bVar70) == bVar70) &
                      0xe0U) + cVar28;
        pcVar2[0xf] = (-((byte)((0x19 < bVar71) * '\x19' | (0x19 >= bVar71) * bVar71) == bVar71) &
                      0xe0U) + cVar29;
        uVar33 = uVar33 + 0x20;
      } while (uVar32 != uVar33);
      if (uVar1 == uVar32) {
        return;
      }
      uVar33 = uVar32;
      if ((uVar31 & 0x18) == 0) goto LAB_1800012e6;
    }
    uVar32 = uVar31 & 0xfffffffffffffff8;
    do {
      uVar4 = *(undefined8 *)(param_2 + uVar33);
      bVar34 = (char)uVar4 + 0x9f;
      cVar36 = (char)((ulonglong)uVar4 >> 8);
      bVar35 = cVar36 + 0x9f;
      cVar38 = (char)((ulonglong)uVar4 >> 0x10);
      bVar37 = cVar38 + 0x9f;
      cVar40 = (char)((ulonglong)uVar4 >> 0x18);
      bVar39 = cVar40 + 0x9f;
      cVar42 = (char)((ulonglong)uVar4 >> 0x20);
      bVar41 = cVar42 + 0x9f;
      cVar44 = (char)((ulonglong)uVar4 >> 0x28);
      bVar43 = cVar44 + 0x9f;
      cVar46 = (char)((ulonglong)uVar4 >> 0x30);
      cVar5 = (char)((ulonglong)uVar4 >> 0x38);
      bVar45 = cVar46 + 0x9f;
      bVar47 = cVar5 + 0x9f;
      *(ulonglong *)(param_1 + uVar33) =
           CONCAT17((~-((byte)((bVar47 < 0x1a) * '\x1a' | (bVar47 >= 0x1a) * bVar47) == bVar47) &
                    0xe0U) + cVar5,
                    CONCAT16((~-((byte)((bVar45 < 0x1a) * '\x1a' | (bVar45 >= 0x1a) * bVar45) ==
                                bVar45) & 0xe0U) + cVar46,
                             CONCAT15((~-((byte)((bVar43 < 0x1a) * '\x1a' |
                                                (bVar43 >= 0x1a) * bVar43) == bVar43) & 0xe0U) +
                                      cVar44,CONCAT14((~-((byte)((bVar41 < 0x1a) * '\x1a' |
                                                                (bVar41 >= 0x1a) * bVar41) == bVar41
                                                         ) & 0xe0U) + cVar42,
                                                      CONCAT13((~-((byte)((bVar39 < 0x1a) * '\x1a' |
                                                                         (bVar39 >= 0x1a) * bVar39)
                                                                  == bVar39) & 0xe0U) + cVar40,
                                                               CONCAT12((~-((byte)((bVar37 < 0x1a) *
                                                                                   '\x1a' | (bVar37 
                                                  >= 0x1a) * bVar37) == bVar37) & 0xe0U) + cVar38,
                                                  CONCAT11((~-((byte)((bVar35 < 0x1a) * '\x1a' |
                                                                     (bVar35 >= 0x1a) * bVar35) ==
                                                              bVar35) & 0xe0U) + cVar36,
                                                           (~-((byte)((bVar34 < 0x1a) * '\x1a' |
                                                                     (bVar34 >= 0x1a) * bVar34) ==
                                                              bVar34) & 0xe0U) + (char)uVar4)))))));
      uVar33 = uVar33 + 8;
    } while (uVar32 != uVar33);
    if (uVar1 == uVar32) {
      return;
    }
  }
LAB_1800012e6:
  uVar33 = uVar32;
  if ((uVar31 & 1) != 0) {
    cVar5 = *(char *)(param_2 + uVar32);
    cVar36 = cVar5 + -0x20;
    if (0x19 < (byte)(cVar5 + 0x9fU)) {
      cVar36 = cVar5;
    }
    *(char *)(param_1 + uVar32) = cVar36;
    uVar33 = uVar32 | 1;
  }
  if (uVar31 != (uVar32 | 1)) {
    do {
      cVar5 = *(char *)(param_2 + uVar33);
      cVar36 = cVar5 + -0x20;
      if (0x19 < (byte)(cVar5 + 0x9fU)) {
        cVar36 = cVar5;
      }
      *(char *)(param_1 + uVar33) = cVar36;
      cVar5 = *(char *)(param_2 + 1 + uVar33);
      cVar36 = cVar5 + -0x20;
      if (0x19 < (byte)(cVar5 + 0x9fU)) {
        cVar36 = cVar5;
      }
      *(char *)(param_1 + 1 + uVar33) = cVar36;
      uVar33 = uVar33 + 2;
    } while (uVar1 != uVar33);
  }
  return;
}

