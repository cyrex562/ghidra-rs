
/* copy_upper */

void __cdecl copy_upper(int param_1,char *param_2)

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
  char cVar33;
  char cVar34;
  char cVar35;
  char cVar36;
  char cVar37;
  char cVar38;
  char cVar39;
  char cVar40;
  char cVar41;
  char cVar42;
  char cVar43;
  char cVar44;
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
  byte bVar66;
  byte bVar67;
  byte bVar68;
  char cVar69;
  size_t sVar70;
  uint uVar71;
  uint uVar72;
  uint uVar73;
  byte bVar74;
  char cVar76;
  byte bVar75;
  char cVar78;
  byte bVar77;
  char cVar80;
  byte bVar79;
  char cVar82;
  byte bVar81;
  char cVar84;
  byte bVar83;
  char cVar86;
  byte bVar85;
  byte bVar87;
  byte bVar88;
  byte bVar89;
  byte bVar90;
  byte bVar91;
  byte bVar92;
  byte bVar93;
  byte bVar94;
  byte bVar95;
  byte bVar96;
  byte bVar97;
  byte bVar98;
  byte bVar99;
  byte bVar100;
  byte bVar101;
  byte bVar102;
  byte bVar103;
  byte bVar104;
  byte bVar105;
  byte bVar106;
  byte bVar107;
  byte bVar108;
  byte bVar109;
  byte bVar110;
  byte bVar111;
  byte bVar112;
  byte bVar113;
  byte bVar114;
  byte bVar115;
  byte bVar116;
  byte bVar117;
  byte bVar118;
  byte bVar119;
  
  cVar39 = cRam00000003;
  cVar38 = cRam00000002;
  cVar69 = _feat_00;
  cVar5 = DAT_00000000;
  sVar70 = _strlen(param_2);
  bVar68 = bRam0000002f;
  bVar67 = bRam0000002e;
  bVar66 = bRam0000002d;
  bVar65 = bRam0000002c;
  bVar64 = bRam0000002b;
  bVar63 = bRam0000002a;
  bVar62 = bRam00000029;
  bVar61 = bRam00000028;
  bVar87 = bRam00000027;
  bVar85 = bRam00000026;
  bVar83 = bRam00000025;
  bVar81 = bRam00000024;
  bVar79 = bRam00000023;
  bVar77 = bRam00000022;
  bVar75 = bRam00000021;
  bVar74 = DAT_00000020;
  bVar60 = bRam0000001f;
  bVar59 = bRam0000001e;
  bVar58 = bRam0000001d;
  bVar57 = bRam0000001c;
  bVar56 = bRam0000001b;
  bVar55 = bRam0000001a;
  bVar54 = bRam00000019;
  bVar53 = bRam00000018;
  bVar52 = bRam00000017;
  bVar51 = bRam00000016;
  bVar50 = bRam00000015;
  bVar49 = bRam00000014;
  bVar48 = bRam00000013;
  bVar47 = bRam00000012;
  bVar46 = bRam00000011;
  bVar45 = DAT_00000010;
  cVar44 = cRam0000000f;
  cVar86 = cRam0000000e;
  cVar84 = cRam0000000d;
  cVar82 = cRam0000000c;
  cVar80 = cRam0000000b;
  cVar78 = cRam0000000a;
  cVar76 = cRam00000009;
  cVar6 = cRam00000008;
  cVar43 = cRam00000007;
  cVar42 = cRam00000006;
  cVar41 = cRam00000005;
  cVar40 = cRam00000004;
  uVar1 = sVar70 + 1;
  uVar71 = sVar70 + 1 + (uint)(sVar70 == 0xffffffff);
  uVar72 = 0;
  if (0x1f < (uint)(param_1 - (int)param_2) && 7 < uVar1) {
    uVar73 = 0;
    if (0x1f < uVar1) {
      uVar72 = uVar71 & 0xffffffe0;
      uVar73 = 0;
      do {
        pcVar2 = param_2 + uVar73;
        cVar7 = pcVar2[1];
        cVar8 = pcVar2[2];
        cVar9 = pcVar2[3];
        cVar10 = pcVar2[4];
        cVar11 = pcVar2[5];
        cVar12 = pcVar2[6];
        cVar13 = pcVar2[7];
        cVar14 = pcVar2[8];
        cVar15 = pcVar2[9];
        cVar16 = pcVar2[10];
        cVar17 = pcVar2[0xb];
        cVar18 = pcVar2[0xc];
        cVar19 = pcVar2[0xd];
        cVar20 = pcVar2[0xe];
        cVar21 = pcVar2[0xf];
        pcVar3 = param_2 + uVar73 + 0x10;
        cVar22 = *pcVar3;
        cVar23 = pcVar3[1];
        cVar24 = pcVar3[2];
        cVar25 = pcVar3[3];
        cVar26 = pcVar3[4];
        cVar27 = pcVar3[5];
        cVar28 = pcVar3[6];
        cVar29 = pcVar3[7];
        cVar30 = pcVar3[8];
        cVar31 = pcVar3[9];
        cVar32 = pcVar3[10];
        cVar33 = pcVar3[0xb];
        cVar34 = pcVar3[0xc];
        cVar35 = pcVar3[0xd];
        cVar36 = pcVar3[0xe];
        cVar37 = pcVar3[0xf];
        bVar88 = *pcVar2 + cVar5;
        bVar89 = cVar7 + cVar69;
        bVar90 = cVar8 + cVar38;
        bVar91 = cVar9 + cVar39;
        bVar92 = cVar10 + cVar40;
        bVar93 = cVar11 + cVar41;
        bVar94 = cVar12 + cVar42;
        bVar95 = cVar13 + cVar43;
        bVar96 = cVar14 + cVar6;
        bVar97 = cVar15 + cVar76;
        bVar98 = cVar16 + cVar78;
        bVar99 = cVar17 + cVar80;
        bVar100 = cVar18 + cVar82;
        bVar101 = cVar19 + cVar84;
        bVar102 = cVar20 + cVar86;
        bVar103 = cVar21 + cVar44;
        bVar104 = cVar22 + cVar5;
        bVar105 = cVar23 + cVar69;
        bVar106 = cVar24 + cVar38;
        bVar107 = cVar25 + cVar39;
        bVar108 = cVar26 + cVar40;
        bVar109 = cVar27 + cVar41;
        bVar110 = cVar28 + cVar42;
        bVar111 = cVar29 + cVar43;
        bVar112 = cVar30 + cVar6;
        bVar113 = cVar31 + cVar76;
        bVar114 = cVar32 + cVar78;
        bVar115 = cVar33 + cVar80;
        bVar116 = cVar34 + cVar82;
        bVar117 = cVar35 + cVar84;
        bVar118 = cVar36 + cVar86;
        bVar119 = cVar37 + cVar44;
        pcVar3 = (char *)(param_1 + uVar73);
        *pcVar3 = (-((byte)((bVar45 < bVar88) * bVar45 | (bVar45 >= bVar88) * bVar88) == bVar88) &
                  bVar74) + *pcVar2;
        pcVar3[1] = (-((byte)((bVar46 < bVar89) * bVar46 | (bVar46 >= bVar89) * bVar89) == bVar89) &
                    bVar75) + cVar7;
        pcVar3[2] = (-((byte)((bVar47 < bVar90) * bVar47 | (bVar47 >= bVar90) * bVar90) == bVar90) &
                    bVar77) + cVar8;
        pcVar3[3] = (-((byte)((bVar48 < bVar91) * bVar48 | (bVar48 >= bVar91) * bVar91) == bVar91) &
                    bVar79) + cVar9;
        pcVar3[4] = (-((byte)((bVar49 < bVar92) * bVar49 | (bVar49 >= bVar92) * bVar92) == bVar92) &
                    bVar81) + cVar10;
        pcVar3[5] = (-((byte)((bVar50 < bVar93) * bVar50 | (bVar50 >= bVar93) * bVar93) == bVar93) &
                    bVar83) + cVar11;
        pcVar3[6] = (-((byte)((bVar51 < bVar94) * bVar51 | (bVar51 >= bVar94) * bVar94) == bVar94) &
                    bVar85) + cVar12;
        pcVar3[7] = (-((byte)((bVar52 < bVar95) * bVar52 | (bVar52 >= bVar95) * bVar95) == bVar95) &
                    bVar87) + cVar13;
        pcVar3[8] = (-((byte)((bVar53 < bVar96) * bVar53 | (bVar53 >= bVar96) * bVar96) == bVar96) &
                    bVar61) + cVar14;
        pcVar3[9] = (-((byte)((bVar54 < bVar97) * bVar54 | (bVar54 >= bVar97) * bVar97) == bVar97) &
                    bVar62) + cVar15;
        pcVar3[10] = (-((byte)((bVar55 < bVar98) * bVar55 | (bVar55 >= bVar98) * bVar98) == bVar98)
                     & bVar63) + cVar16;
        pcVar3[0xb] = (-((byte)((bVar56 < bVar99) * bVar56 | (bVar56 >= bVar99) * bVar99) == bVar99)
                      & bVar64) + cVar17;
        pcVar3[0xc] = (-((byte)((bVar57 < bVar100) * bVar57 | (bVar57 >= bVar100) * bVar100) ==
                        bVar100) & bVar65) + cVar18;
        pcVar3[0xd] = (-((byte)((bVar58 < bVar101) * bVar58 | (bVar58 >= bVar101) * bVar101) ==
                        bVar101) & bVar66) + cVar19;
        pcVar3[0xe] = (-((byte)((bVar59 < bVar102) * bVar59 | (bVar59 >= bVar102) * bVar102) ==
                        bVar102) & bVar67) + cVar20;
        pcVar3[0xf] = (-((byte)((bVar60 < bVar103) * bVar60 | (bVar60 >= bVar103) * bVar103) ==
                        bVar103) & bVar68) + cVar21;
        pcVar2 = (char *)(param_1 + 0x10 + uVar73);
        *pcVar2 = (-((byte)((bVar45 < bVar104) * bVar45 | (bVar45 >= bVar104) * bVar104) == bVar104)
                  & bVar74) + cVar22;
        pcVar2[1] = (-((byte)((bVar46 < bVar105) * bVar46 | (bVar46 >= bVar105) * bVar105) ==
                      bVar105) & bVar75) + cVar23;
        pcVar2[2] = (-((byte)((bVar47 < bVar106) * bVar47 | (bVar47 >= bVar106) * bVar106) ==
                      bVar106) & bVar77) + cVar24;
        pcVar2[3] = (-((byte)((bVar48 < bVar107) * bVar48 | (bVar48 >= bVar107) * bVar107) ==
                      bVar107) & bVar79) + cVar25;
        pcVar2[4] = (-((byte)((bVar49 < bVar108) * bVar49 | (bVar49 >= bVar108) * bVar108) ==
                      bVar108) & bVar81) + cVar26;
        pcVar2[5] = (-((byte)((bVar50 < bVar109) * bVar50 | (bVar50 >= bVar109) * bVar109) ==
                      bVar109) & bVar83) + cVar27;
        pcVar2[6] = (-((byte)((bVar51 < bVar110) * bVar51 | (bVar51 >= bVar110) * bVar110) ==
                      bVar110) & bVar85) + cVar28;
        pcVar2[7] = (-((byte)((bVar52 < bVar111) * bVar52 | (bVar52 >= bVar111) * bVar111) ==
                      bVar111) & bVar87) + cVar29;
        pcVar2[8] = (-((byte)((bVar53 < bVar112) * bVar53 | (bVar53 >= bVar112) * bVar112) ==
                      bVar112) & bVar61) + cVar30;
        pcVar2[9] = (-((byte)((bVar54 < bVar113) * bVar54 | (bVar54 >= bVar113) * bVar113) ==
                      bVar113) & bVar62) + cVar31;
        pcVar2[10] = (-((byte)((bVar55 < bVar114) * bVar55 | (bVar55 >= bVar114) * bVar114) ==
                       bVar114) & bVar63) + cVar32;
        pcVar2[0xb] = (-((byte)((bVar56 < bVar115) * bVar56 | (bVar56 >= bVar115) * bVar115) ==
                        bVar115) & bVar64) + cVar33;
        pcVar2[0xc] = (-((byte)((bVar57 < bVar116) * bVar57 | (bVar57 >= bVar116) * bVar116) ==
                        bVar116) & bVar65) + cVar34;
        pcVar2[0xd] = (-((byte)((bVar58 < bVar117) * bVar58 | (bVar58 >= bVar117) * bVar117) ==
                        bVar117) & bVar66) + cVar35;
        pcVar2[0xe] = (-((byte)((bVar59 < bVar118) * bVar59 | (bVar59 >= bVar118) * bVar118) ==
                        bVar118) & bVar67) + cVar36;
        pcVar2[0xf] = (-((byte)((bVar60 < bVar119) * bVar60 | (bVar60 >= bVar119) * bVar119) ==
                        bVar119) & bVar68) + cVar37;
        uVar73 = uVar73 + 0x20;
      } while (uVar72 != uVar73);
      if (uVar1 == uVar72) {
        return;
      }
      uVar73 = uVar72;
      if ((uVar71 & 0x18) == 0) goto LAB_00008ec1;
    }
    bVar60 = bRam00000057;
    bVar59 = bRam00000056;
    bVar58 = bRam00000055;
    bVar57 = bRam00000054;
    bVar56 = bRam00000053;
    bVar55 = bRam00000052;
    bVar54 = bRam00000051;
    bVar53 = DAT_00000050;
    bVar52 = bRam00000047;
    bVar51 = bRam00000046;
    bVar50 = bRam00000045;
    bVar49 = bRam00000044;
    bVar48 = bRam00000043;
    bVar47 = bRam00000042;
    bVar46 = bRam00000041;
    bVar45 = DAT_00000040;
    cVar43 = cRam00000037;
    cVar42 = cRam00000036;
    cVar41 = cRam00000035;
    cVar40 = cRam00000034;
    cVar39 = cRam00000033;
    cVar38 = cRam00000032;
    cVar69 = cRam00000031;
    cVar5 = DAT_00000030;
    uVar72 = uVar71 & 0xfffffff8;
    do {
      uVar4 = *(undefined8 *)(param_2 + uVar73);
      bVar74 = (char)uVar4 + cVar5;
      cVar76 = (char)((ulonglong)uVar4 >> 8);
      bVar75 = cVar76 + cVar69;
      cVar78 = (char)((ulonglong)uVar4 >> 0x10);
      bVar77 = cVar78 + cVar38;
      cVar80 = (char)((ulonglong)uVar4 >> 0x18);
      bVar79 = cVar80 + cVar39;
      cVar82 = (char)((ulonglong)uVar4 >> 0x20);
      bVar81 = cVar82 + cVar40;
      cVar84 = (char)((ulonglong)uVar4 >> 0x28);
      bVar83 = cVar84 + cVar41;
      cVar86 = (char)((ulonglong)uVar4 >> 0x30);
      cVar6 = (char)((ulonglong)uVar4 >> 0x38);
      bVar85 = cVar86 + cVar42;
      bVar87 = cVar6 + cVar43;
      *(ulonglong *)(param_1 + uVar73) =
           CONCAT17((~-((byte)((bVar87 < bVar52) * bVar52 | (bVar87 >= bVar52) * bVar87) == bVar87)
                    & bVar60) + cVar6,
                    CONCAT16((~-((byte)((bVar85 < bVar51) * bVar51 | (bVar85 >= bVar51) * bVar85) ==
                                bVar85) & bVar59) + cVar86,
                             CONCAT15((~-((byte)((bVar83 < bVar50) * bVar50 |
                                                (bVar83 >= bVar50) * bVar83) == bVar83) & bVar58) +
                                      cVar84,CONCAT14((~-((byte)((bVar81 < bVar49) * bVar49 |
                                                                (bVar81 >= bVar49) * bVar81) ==
                                                         bVar81) & bVar57) + cVar82,
                                                      CONCAT13((~-((byte)((bVar79 < bVar48) * bVar48
                                                                         | (bVar79 >= bVar48) *
                                                                           bVar79) == bVar79) &
                                                               bVar56) + cVar80,
                                                               CONCAT12((~-((byte)((bVar77 < bVar47)
                                                                                   * bVar47 |
                                                                                  (bVar77 >= bVar47)
                                                                                  * bVar77) ==
                                                                           bVar77) & bVar55) +
                                                                        cVar78,CONCAT11((~-((byte)((
                                                  bVar75 < bVar46) * bVar46 |
                                                  (bVar75 >= bVar46) * bVar75) == bVar75) & bVar54)
                                                  + cVar76,(~-((byte)((bVar74 < bVar45) * bVar45 |
                                                                     (bVar74 >= bVar45) * bVar74) ==
                                                              bVar74) & bVar53) + (char)uVar4)))))))
      ;
      uVar73 = uVar73 + 8;
    } while (uVar72 != uVar73);
    if (uVar1 == uVar72) {
      return;
    }
  }
LAB_00008ec1:
  uVar73 = uVar72;
  if ((uVar71 & 1) != 0) {
    cVar5 = param_2[uVar72];
    cVar69 = cVar5 + -0x20;
    if (0x19 < (byte)(cVar5 + 0x9fU)) {
      cVar69 = cVar5;
    }
    *(char *)(param_1 + uVar72) = cVar69;
    uVar73 = uVar72 | 1;
  }
  if (uVar71 != (uVar72 | 1)) {
    do {
      cVar5 = param_2[uVar73];
      cVar69 = cVar5 + -0x20;
      if (0x19 < (byte)(cVar5 + 0x9fU)) {
        cVar69 = cVar5;
      }
      *(char *)(param_1 + uVar73) = cVar69;
      cVar5 = param_2[uVar73 + 1];
      cVar69 = cVar5 + -0x20;
      if (0x19 < (byte)(cVar5 + 0x9fU)) {
        cVar69 = cVar5;
      }
      *(char *)(param_1 + 1 + uVar73) = cVar69;
      uVar73 = uVar73 + 2;
    } while (uVar1 != uVar73);
  }
  return;
}

