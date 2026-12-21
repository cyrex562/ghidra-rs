
void copy_upper(int param_1,char *param_2)

{
  uint uVar1;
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
  char cVar30;
  char cVar31;
  char cVar32;
  size_t sVar33;
  uint uVar34;
  uint uVar35;
  uint uVar36;
  char cVar37;
  char cVar38;
  char cVar39;
  byte bVar40;
  byte bVar41;
  byte bVar42;
  byte bVar43;
  byte bVar44;
  byte bVar45;
  byte bVar46;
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
  
  sVar33 = strlen(param_2);
  uVar1 = sVar33 + 1;
  uVar34 = sVar33 + 1 + (uint)(sVar33 == 0xffffffff);
  uVar36 = 0;
  if (0x1f < (uint)(param_1 - (int)param_2) && 7 < uVar1) {
    uVar35 = 0;
    if (0x1f < uVar1) {
      uVar36 = uVar34 & 0xffffffe0;
      uVar35 = 0;
      do {
        pcVar2 = param_2 + uVar35;
        cVar5 = pcVar2[1];
        cVar37 = pcVar2[2];
        cVar38 = pcVar2[3];
        cVar39 = pcVar2[4];
        cVar6 = pcVar2[5];
        cVar7 = pcVar2[6];
        cVar8 = pcVar2[7];
        cVar9 = pcVar2[8];
        cVar10 = pcVar2[9];
        cVar11 = pcVar2[10];
        cVar12 = pcVar2[0xb];
        cVar13 = pcVar2[0xc];
        cVar14 = pcVar2[0xd];
        cVar15 = pcVar2[0xe];
        cVar16 = pcVar2[0xf];
        pcVar3 = param_2 + uVar35 + 0x10;
        cVar17 = *pcVar3;
        cVar18 = pcVar3[1];
        cVar19 = pcVar3[2];
        cVar20 = pcVar3[3];
        cVar21 = pcVar3[4];
        cVar22 = pcVar3[5];
        cVar23 = pcVar3[6];
        cVar24 = pcVar3[7];
        cVar25 = pcVar3[8];
        cVar26 = pcVar3[9];
        cVar27 = pcVar3[10];
        cVar28 = pcVar3[0xb];
        cVar29 = pcVar3[0xc];
        cVar30 = pcVar3[0xd];
        cVar31 = pcVar3[0xe];
        cVar32 = pcVar3[0xf];
        bVar40 = *pcVar2 + 3;
        bVar41 = cVar39 + 0x8b;
        bVar42 = cVar6 + 0x75;
        bVar43 = cVar7 + 0xc;
        bVar44 = cVar8 + 0x8b;
        bVar45 = cVar9 + 0x7d;
        bVar46 = cVar10 + 8;
        bVar47 = cVar11 + 0x89;
        bVar48 = cVar12 + 0x34;
        bVar49 = cVar13 + 0x24;
        bVar50 = cVar14 + 0x89;
        bVar51 = cVar15 + 0x5d;
        bVar52 = cVar16 - 0x18;
        bVar53 = cVar17 + 3;
        bVar54 = cVar21 + 0x8b;
        bVar55 = cVar22 + 0x75;
        bVar56 = cVar23 + 0xc;
        bVar57 = cVar24 + 0x8b;
        bVar58 = cVar25 + 0x7d;
        bVar59 = cVar26 + 8;
        bVar60 = cVar27 + 0x89;
        bVar61 = cVar28 + 0x34;
        bVar62 = cVar29 + 0x24;
        bVar63 = cVar30 + 0x89;
        bVar64 = cVar31 + 0x5d;
        bVar65 = cVar32 - 0x18;
        pcVar3 = (char *)(param_1 + uVar35);
        *pcVar3 = (-((byte)((3 < bVar40) * '\x03' | (3 >= bVar40) * bVar40) == bVar40) & 3U) +
                  *pcVar2;
        pcVar3[1] = cVar5;
        pcVar3[2] = cVar37;
        pcVar3[3] = cVar38;
        pcVar3[4] = (-((byte)((0x8b < bVar41) * -0x75 | (0x8b >= bVar41) * bVar41) == bVar41) &
                    0x8bU) + cVar39;
        pcVar3[5] = (-((byte)((0x75 < bVar42) * 'u' | (0x75 >= bVar42) * bVar42) == bVar42) & 0x75U)
                    + cVar6;
        pcVar3[6] = (-((byte)((0xc < bVar43) * '\f' | (0xc >= bVar43) * bVar43) == bVar43) & 0xcU) +
                    cVar7;
        pcVar3[7] = (-((byte)((0x8b < bVar44) * -0x75 | (0x8b >= bVar44) * bVar44) == bVar44) &
                    0x8bU) + cVar8;
        pcVar3[8] = (-((byte)((0x7d < bVar45) * '}' | (0x7d >= bVar45) * bVar45) == bVar45) & 0x7dU)
                    + cVar9;
        pcVar3[9] = (-((byte)((8 < bVar46) * '\b' | (8 >= bVar46) * bVar46) == bVar46) & 8U) +
                    cVar10;
        pcVar3[10] = (-((byte)((0x89 < bVar47) * -0x77 | (0x89 >= bVar47) * bVar47) == bVar47) &
                     0x89U) + cVar11;
        pcVar3[0xb] = (-((byte)((0x34 < bVar48) * '4' | (0x34 >= bVar48) * bVar48) == bVar48) &
                      0x34U) + cVar12;
        pcVar3[0xc] = (-((byte)((0x24 < bVar49) * '$' | (0x24 >= bVar49) * bVar49) == bVar49) &
                      0x24U) + cVar13;
        pcVar3[0xd] = (-((byte)((0x89 < bVar50) * -0x77 | (0x89 >= bVar50) * bVar50) == bVar50) &
                      0x89U) + cVar14;
        pcVar3[0xe] = (-((byte)((0x5d < bVar51) * ']' | (0x5d >= bVar51) * bVar51) == bVar51) &
                      0x5dU) + cVar15;
        pcVar3[0xf] = (-((byte)((0xe8 < bVar52) * -0x18 | (0xe8 >= bVar52) * bVar52) == bVar52) &
                      0xe8U) + cVar16;
        pcVar2 = (char *)(param_1 + 0x10 + uVar35);
        *pcVar2 = (-((byte)((3 < bVar53) * '\x03' | (3 >= bVar53) * bVar53) == bVar53) & 3U) +
                  cVar17;
        pcVar2[1] = cVar18;
        pcVar2[2] = cVar19;
        pcVar2[3] = cVar20;
        pcVar2[4] = (-((byte)((0x8b < bVar54) * -0x75 | (0x8b >= bVar54) * bVar54) == bVar54) &
                    0x8bU) + cVar21;
        pcVar2[5] = (-((byte)((0x75 < bVar55) * 'u' | (0x75 >= bVar55) * bVar55) == bVar55) & 0x75U)
                    + cVar22;
        pcVar2[6] = (-((byte)((0xc < bVar56) * '\f' | (0xc >= bVar56) * bVar56) == bVar56) & 0xcU) +
                    cVar23;
        pcVar2[7] = (-((byte)((0x8b < bVar57) * -0x75 | (0x8b >= bVar57) * bVar57) == bVar57) &
                    0x8bU) + cVar24;
        pcVar2[8] = (-((byte)((0x7d < bVar58) * '}' | (0x7d >= bVar58) * bVar58) == bVar58) & 0x7dU)
                    + cVar25;
        pcVar2[9] = (-((byte)((8 < bVar59) * '\b' | (8 >= bVar59) * bVar59) == bVar59) & 8U) +
                    cVar26;
        pcVar2[10] = (-((byte)((0x89 < bVar60) * -0x77 | (0x89 >= bVar60) * bVar60) == bVar60) &
                     0x89U) + cVar27;
        pcVar2[0xb] = (-((byte)((0x34 < bVar61) * '4' | (0x34 >= bVar61) * bVar61) == bVar61) &
                      0x34U) + cVar28;
        pcVar2[0xc] = (-((byte)((0x24 < bVar62) * '$' | (0x24 >= bVar62) * bVar62) == bVar62) &
                      0x24U) + cVar29;
        pcVar2[0xd] = (-((byte)((0x89 < bVar63) * -0x77 | (0x89 >= bVar63) * bVar63) == bVar63) &
                      0x89U) + cVar30;
        pcVar2[0xe] = (-((byte)((0x5d < bVar64) * ']' | (0x5d >= bVar64) * bVar64) == bVar64) &
                      0x5dU) + cVar31;
        pcVar2[0xf] = (-((byte)((0xe8 < bVar65) * -0x18 | (0xe8 >= bVar65) * bVar65) == bVar65) &
                      0xe8U) + cVar32;
        uVar35 = uVar35 + 0x20;
      } while (uVar36 != uVar35);
      if (uVar1 == uVar36) {
        return;
      }
      uVar35 = uVar36;
      if ((uVar34 & 0x18) == 0) goto LAB_00010302;
    }
    uVar36 = uVar34 & 0xfffffff8;
    do {
      uVar4 = *(undefined8 *)(param_2 + uVar35);
      bVar40 = (char)uVar4 + 3;
      cVar37 = (char)((ulonglong)uVar4 >> 0x20);
      bVar41 = cVar37 + 0x8b;
      cVar38 = (char)((ulonglong)uVar4 >> 0x28);
      bVar42 = cVar38 + 0x75;
      cVar39 = (char)((ulonglong)uVar4 >> 0x30);
      cVar5 = (char)((ulonglong)uVar4 >> 0x38);
      bVar43 = cVar39 + 0xc;
      bVar44 = cVar5 + 0x8b;
      *(ulonglong *)(param_1 + uVar35) =
           CONCAT17((~-((byte)((bVar44 < 0x8b) * -0x75 | (bVar44 >= 0x8b) * bVar44) == bVar44) &
                    0x8bU) + cVar5,
                    CONCAT16((~-((byte)((bVar43 < 0xc) * '\f' | (bVar43 >= 0xc) * bVar43) == bVar43)
                             & 0xcU) + cVar39,
                             CONCAT15((~-((byte)((bVar42 < 0x75) * 'u' | (bVar42 >= 0x75) * bVar42)
                                         == bVar42) & 0x75U) + cVar38,
                                      CONCAT14((~-((byte)((bVar41 < 0x8b) * -0x75 |
                                                         (bVar41 >= 0x8b) * bVar41) == bVar41) &
                                               0x8bU) + cVar37,
                                               CONCAT13((char)((ulonglong)uVar4 >> 0x18),
                                                        CONCAT12((char)((ulonglong)uVar4 >> 0x10),
                                                                 CONCAT11((char)((ulonglong)uVar4 >>
                                                                                8),(~-((byte)((
                                                  bVar40 < 3) * '\x03' | (bVar40 >= 3) * bVar40) ==
                                                  bVar40) & 3U) + (char)uVar4)))))));
      uVar35 = uVar35 + 8;
    } while (uVar36 != uVar35);
    if (uVar1 == uVar36) {
      return;
    }
  }
LAB_00010302:
  uVar35 = uVar36;
  if ((uVar34 & 1) != 0) {
    cVar5 = param_2[uVar36];
    cVar37 = cVar5 + -0x20;
    if (0x19 < (byte)(cVar5 + 0x9fU)) {
      cVar37 = cVar5;
    }
    *(char *)(param_1 + uVar36) = cVar37;
    uVar35 = uVar36 | 1;
  }
  if (uVar34 != (uVar36 | 1)) {
    do {
      cVar5 = param_2[uVar35];
      cVar37 = cVar5 + -0x20;
      if (0x19 < (byte)(cVar5 + 0x9fU)) {
        cVar37 = cVar5;
      }
      *(char *)(param_1 + uVar35) = cVar37;
      cVar5 = param_2[uVar35 + 1];
      cVar37 = cVar5 + -0x20;
      if (0x19 < (byte)(cVar5 + 0x9fU)) {
        cVar37 = cVar5;
      }
      *(char *)(param_1 + 1 + uVar35) = cVar37;
      uVar35 = uVar35 + 2;
    } while (uVar1 != uVar35);
  }
  return;
}

