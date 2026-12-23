
void copy_upper(longlong param_1,char *param_2)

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
  byte bVar13;
  char cVar14;
  char cVar15;
  char cVar16;
  char cVar17;
  char cVar18;
  byte bVar19;
  byte bVar20;
  byte bVar21;
  size_t sVar22;
  undefined4 extraout_var;
  longlong lVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  byte bVar27;
  char cVar29;
  byte bVar28;
  char cVar31;
  byte bVar30;
  char cVar33;
  byte bVar32;
  char cVar35;
  byte bVar34;
  char cVar37;
  byte bVar36;
  char cVar39;
  byte bVar38;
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
  
  sVar22 = strlen(param_2);
  lVar23 = CONCAT44(extraout_var,sVar22);
  uVar1 = lVar23 + 1;
  uVar24 = lVar23 + 1 + (ulonglong)(lVar23 == -1);
  if ((ulonglong)(param_1 - (longlong)param_2) < 0x20 || uVar1 < 8) {
    uVar25 = 0;
  }
  else {
    if (uVar1 < 0x20) {
      uVar26 = 0;
    }
    else {
      uVar25 = uVar24 & 0xffffffffffffffe0;
      uVar26 = 0;
      do {
        pcVar2 = param_2 + uVar26;
        cVar5 = pcVar2[1];
        cVar29 = pcVar2[2];
        cVar31 = pcVar2[3];
        cVar33 = pcVar2[4];
        bVar27 = pcVar2[5];
        bVar28 = pcVar2[6];
        bVar30 = pcVar2[7];
        cVar35 = pcVar2[8];
        cVar37 = pcVar2[9];
        cVar39 = pcVar2[10];
        cVar6 = pcVar2[0xb];
        cVar7 = pcVar2[0xc];
        bVar32 = pcVar2[0xd];
        bVar34 = pcVar2[0xe];
        bVar36 = pcVar2[0xf];
        pcVar3 = param_2 + uVar26 + 0x10;
        cVar8 = *pcVar3;
        cVar9 = pcVar3[1];
        cVar10 = pcVar3[2];
        cVar11 = pcVar3[3];
        cVar12 = pcVar3[4];
        bVar38 = pcVar3[5];
        bVar40 = pcVar3[6];
        bVar13 = pcVar3[7];
        cVar14 = pcVar3[8];
        cVar15 = pcVar3[9];
        cVar16 = pcVar3[10];
        cVar17 = pcVar3[0xb];
        cVar18 = pcVar3[0xc];
        bVar19 = pcVar3[0xd];
        bVar20 = pcVar3[0xe];
        bVar21 = pcVar3[0xf];
        bVar41 = *pcVar2 + 0x66;
        bVar42 = cVar5 + 0xf;
        bVar43 = cVar29 + 0x6f;
        bVar44 = cVar31 + 0xd;
        bVar45 = cVar33 + 0x10;
        bVar46 = cVar35 + 0x66;
        bVar47 = cVar37 + 0xf;
        bVar48 = cVar39 + 0x6f;
        bVar49 = cVar6 + 0x15;
        bVar50 = cVar7 + 0x20;
        bVar51 = cVar8 + 0x66;
        bVar52 = cVar9 + 0xf;
        bVar53 = cVar10 + 0x6f;
        bVar54 = cVar11 + 0xd;
        bVar55 = cVar12 + 0x10;
        bVar56 = cVar14 + 0x66;
        bVar57 = cVar15 + 0xf;
        bVar58 = cVar16 + 0x6f;
        bVar59 = cVar17 + 0x15;
        bVar60 = cVar18 + 0x20;
        pcVar3 = (char *)(param_1 + uVar26);
        *pcVar3 = (-((byte)((0xf < bVar41) * '\x0f' | (0xf >= bVar41) * bVar41) == bVar41) & 0xfdU)
                  + *pcVar2;
        pcVar3[1] = (-((byte)((0x6f < bVar42) * 'o' | (0x6f >= bVar42) * bVar42) == bVar42) & 0x66U)
                    + cVar5;
        pcVar3[2] = (-((byte)((100 < bVar43) * 'd' | (100 >= bVar43) * bVar43) == bVar43) & 0xfU) +
                    cVar29;
        pcVar3[3] = (-((byte)((6 < bVar44) * '\x06' | (6 >= bVar44) * bVar44) == bVar44) & 0xdaU) +
                    cVar31;
        pcVar3[4] = (-((byte)((0x10 < bVar45) * '\x10' | (0x10 >= bVar45) * bVar45) == bVar45) &
                    0xf9U) + cVar33;
        pcVar3[5] = (-((byte)((0x66 < bVar27) * 'f' | (0x66 >= bVar27) * bVar27) == bVar27) & 0x66U)
                    + bVar27;
        pcVar3[6] = (-((byte)((0xf < bVar28) * '\x0f' | (0xf >= bVar28) * bVar28) == bVar28) & 0xfU)
                    + bVar28;
        pcVar3[7] = (-((byte)((0x6f < bVar30) * 'o' | (0x6f >= bVar30) * bVar30) == bVar30) & 0x74U)
                    + bVar30;
        pcVar3[8] = (-((byte)((0xeb < bVar46) * -0x15 | (0xeb >= bVar46) * bVar46) == bVar46) &
                    0xfdU) + cVar35;
        pcVar3[9] = (-((byte)((0x66 < bVar47) * 'f' | (0x66 >= bVar47) * bVar47) == bVar47) & 0x66U)
                    + cVar37;
        pcVar3[10] = (-((byte)((0xf < bVar48) * '\x0f' | (0xf >= bVar48) * bVar48) == bVar48) & 0xfU
                     ) + cVar39;
        pcVar3[0xb] = (-((byte)((0xfc < bVar49) * -4 | (0xfc >= bVar49) * bVar49) == bVar49) & 0x6fU
                      ) + cVar6;
        pcVar3[0xc] = (-((byte)((0xe8 < bVar50) * -0x18 | (0xe8 >= bVar50) * bVar50) == bVar50) &
                      0xeeU) + cVar7;
        pcVar3[0xd] = (-((byte)((0x66 < bVar32) * 'f' | (0x66 >= bVar32) * bVar32) == bVar32) &
                      0x66U) + bVar32;
        pcVar3[0xe] = (-((byte)((0xf < bVar34) * '\x0f' | (0xf >= bVar34) * bVar34) == bVar34) &
                      0xfU) + bVar34;
        pcVar3[0xf] = (-((byte)((0x6f < bVar36) * 'o' | (0x6f >= bVar36) * bVar36) == bVar36) &
                      0xdaU) + bVar36;
        pcVar2 = (char *)(param_1 + 0x10 + uVar26);
        *pcVar2 = (-((byte)((0xf < bVar51) * '\x0f' | (0xf >= bVar51) * bVar51) == bVar51) & 0xfdU)
                  + cVar8;
        pcVar2[1] = (-((byte)((0x6f < bVar52) * 'o' | (0x6f >= bVar52) * bVar52) == bVar52) & 0x66U)
                    + cVar9;
        pcVar2[2] = (-((byte)((100 < bVar53) * 'd' | (100 >= bVar53) * bVar53) == bVar53) & 0xfU) +
                    cVar10;
        pcVar2[3] = (-((byte)((6 < bVar54) * '\x06' | (6 >= bVar54) * bVar54) == bVar54) & 0xdaU) +
                    cVar11;
        pcVar2[4] = (-((byte)((0x10 < bVar55) * '\x10' | (0x10 >= bVar55) * bVar55) == bVar55) &
                    0xf9U) + cVar12;
        pcVar2[5] = (-((byte)((0x66 < bVar38) * 'f' | (0x66 >= bVar38) * bVar38) == bVar38) & 0x66U)
                    + bVar38;
        pcVar2[6] = (-((byte)((0xf < bVar40) * '\x0f' | (0xf >= bVar40) * bVar40) == bVar40) & 0xfU)
                    + bVar40;
        pcVar2[7] = (-((byte)((0x6f < bVar13) * 'o' | (0x6f >= bVar13) * bVar13) == bVar13) & 0x74U)
                    + bVar13;
        pcVar2[8] = (-((byte)((0xeb < bVar56) * -0x15 | (0xeb >= bVar56) * bVar56) == bVar56) &
                    0xfdU) + cVar14;
        pcVar2[9] = (-((byte)((0x66 < bVar57) * 'f' | (0x66 >= bVar57) * bVar57) == bVar57) & 0x66U)
                    + cVar15;
        pcVar2[10] = (-((byte)((0xf < bVar58) * '\x0f' | (0xf >= bVar58) * bVar58) == bVar58) & 0xfU
                     ) + cVar16;
        pcVar2[0xb] = (-((byte)((0xfc < bVar59) * -4 | (0xfc >= bVar59) * bVar59) == bVar59) & 0x6fU
                      ) + cVar17;
        pcVar2[0xc] = (-((byte)((0xe8 < bVar60) * -0x18 | (0xe8 >= bVar60) * bVar60) == bVar60) &
                      0xeeU) + cVar18;
        pcVar2[0xd] = (-((byte)((0x66 < bVar19) * 'f' | (0x66 >= bVar19) * bVar19) == bVar19) &
                      0x66U) + bVar19;
        pcVar2[0xe] = (-((byte)((0xf < bVar20) * '\x0f' | (0xf >= bVar20) * bVar20) == bVar20) &
                      0xfU) + bVar20;
        pcVar2[0xf] = (-((byte)((0x6f < bVar21) * 'o' | (0x6f >= bVar21) * bVar21) == bVar21) &
                      0xdaU) + bVar21;
        uVar26 = uVar26 + 0x20;
      } while (uVar25 != uVar26);
      if (uVar1 == uVar25) {
        return;
      }
      uVar26 = uVar25;
      if ((uVar24 & 0x18) == 0) goto LAB_000029e6;
    }
    uVar25 = uVar24 & 0xfffffffffffffff8;
    do {
      uVar4 = *(undefined8 *)(param_2 + uVar26);
      bVar27 = (char)uVar4 + 0x66;
      cVar29 = (char)((ulonglong)uVar4 >> 8);
      bVar28 = cVar29 + 0xf;
      cVar31 = (char)((ulonglong)uVar4 >> 0x10);
      bVar30 = cVar31 - 0x21;
      cVar33 = (char)((ulonglong)uVar4 >> 0x18);
      bVar32 = cVar33 - 0x16;
      cVar35 = (char)((ulonglong)uVar4 >> 0x20);
      bVar34 = cVar35 + 0x66;
      cVar37 = (char)((ulonglong)uVar4 >> 0x28);
      bVar36 = cVar37 + 0xf;
      cVar39 = (char)((ulonglong)uVar4 >> 0x30);
      cVar5 = (char)((ulonglong)uVar4 >> 0x38);
      bVar38 = cVar39 - 4;
      bVar40 = cVar5 - 0x15;
      *(ulonglong *)(param_1 + uVar26) =
           CONCAT17((~-((byte)((bVar40 < 0x49) * 'I' | (bVar40 >= 0x49) * bVar40) == bVar40) & 0x1aU
                    ) + cVar5,
                    CONCAT16((~-((byte)((bVar38 < 0xd0) * -0x30 | (bVar38 >= 0xd0) * bVar38) ==
                                bVar38) & 0xfaU) + cVar39,
                             CONCAT15((~-((byte)((bVar36 < 0x89) * -0x77 | (bVar36 >= 0x89) * bVar36
                                                ) == bVar36) & 0x80U) + cVar37,
                                      CONCAT14((~-((byte)((bVar34 < 0x49) * 'I' |
                                                         (bVar34 >= 0x49) * bVar34) == bVar34) &
                                               0x41U) + cVar35,
                                               CONCAT13((~-((byte)((bVar32 < 0x7d) * '}' |
                                                                  (bVar32 >= 0x7d) * bVar32) ==
                                                           bVar32) & 0xe0U) + cVar33,
                                                        CONCAT12((~-((byte)((bVar30 < 0x74) * 't' |
                                                                           (bVar30 >= 0x74) * bVar30
                                                                           ) == bVar30) & 0x59U) +
                                                                 cVar31,CONCAT11((~-((byte)((bVar28 
                                                  < 0xd1) * -0x2f | (bVar28 >= 0xd1) * bVar28) ==
                                                  bVar28) & 0x8dU) + cVar29,
                                                  (~-((byte)((bVar27 < 0x39) * '9' |
                                                            (bVar27 >= 0x39) * bVar27) == bVar27) &
                                                  0x45U) + (char)uVar4)))))));
      uVar26 = uVar26 + 8;
    } while (uVar25 != uVar26);
    if (uVar1 == uVar25) {
      return;
    }
  }
LAB_000029e6:
  uVar26 = uVar25;
  if ((uVar24 & 1) != 0) {
    cVar5 = param_2[uVar25];
    cVar29 = cVar5 + -0x20;
    if (0x19 < (byte)(cVar5 + 0x9fU)) {
      cVar29 = cVar5;
    }
    *(char *)(param_1 + uVar25) = cVar29;
    uVar26 = uVar25 | 1;
  }
  if (uVar24 != (uVar25 | 1)) {
    do {
      cVar5 = param_2[uVar26];
      cVar29 = cVar5 + -0x20;
      if (0x19 < (byte)(cVar5 + 0x9fU)) {
        cVar29 = cVar5;
      }
      *(char *)(param_1 + uVar26) = cVar29;
      cVar5 = param_2[uVar26 + 1];
      cVar29 = cVar5 + -0x20;
      if (0x19 < (byte)(cVar5 + 0x9fU)) {
        cVar29 = cVar5;
      }
      *(char *)(param_1 + 1 + uVar26) = cVar29;
      uVar26 = uVar26 + 2;
    } while (uVar1 != uVar26);
  }
  return;
}

