
ulong sqlite3FkOldmask(long *param_1,undefined8 *param_2)

{
  ushort *puVar1;
  uint uVar2;
  ushort uVar3;
  uint uVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  int *piVar14;
  ushort *puVar15;
  ushort *puVar16;
  ushort *puVar17;
  ushort *puVar18;
  ushort *puVar19;
  ushort *puVar20;
  ushort *puVar21;
  ushort uVar22;
  ushort *puVar23;
  ushort *puVar24;
  ushort *puVar25;
  ushort *puVar26;
  ushort *puVar27;
  ushort *puVar28;
  ushort *puVar29;
  int *piVar30;
  byte *pbVar31;
  long lVar32;
  ushort *puVar33;
  ulong uVar34;
  undefined1 *puVar35;
  ulong uVar36;
  long lVar37;
  undefined8 *puVar38;
  long lVar39;
  uint *puVar40;
  ulong uVar41;
  byte *pbVar42;
  byte *pbVar43;
  ulong uVar44;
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
  short sVar61;
  byte bVar64;
  byte bVar67;
  byte bVar70;
  byte bVar73;
  undefined8 uVar62;
  byte bVar65;
  short sVar66;
  byte bVar68;
  short sVar69;
  byte bVar71;
  short sVar72;
  byte bVar74;
  byte bVar75;
  byte bVar76;
  byte bVar77;
  byte bVar78;
  byte bVar79;
  byte bVar80;
  undefined1 auVar63 [16];
  byte bVar81;
  uint uVar82;
  byte bVar87;
  byte bVar88;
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
  undefined1 auVar83 [16];
  undefined1 auVar84 [16];
  byte bVar89;
  byte bVar101;
  undefined1 auVar85 [16];
  undefined1 auVar86 [16];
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
  undefined1 auVar102 [16];
  byte bVar117;
  short sVar118;
  short sVar119;
  short sVar120;
  short sVar121;
  short sVar122;
  short sVar124;
  short sVar125;
  short sVar126;
  short sVar127;
  short sVar128;
  short sVar129;
  undefined1 auVar123 [16];
  short sVar130;
  int iVar131;
  int iVar133;
  int iVar134;
  int iVar135;
  undefined1 auVar132 [16];
  int iVar136;
  int iVar139;
  int iVar140;
  int iVar141;
  undefined1 auVar137 [16];
  undefined1 auVar138 [16];
  undefined1 auVar142 [16];
  undefined1 auVar143 [16];
  undefined1 auVar144 [16];
  undefined1 auVar145 [16];
  long local_48;
  
  if (((*(byte *)(*param_1 + 0x31) >> 6 & 1) == 0) || (*(char *)((long)param_2 + 0x3f) != '\0')) {
    return 0;
  }
  piVar30 = (int *)param_2[9];
  if (piVar30 == (int *)0x0) {
    uVar44 = 0;
  }
  else {
    auVar86._8_4_ = 1;
    auVar86._0_8_ = 0x100000001;
    auVar86._12_4_ = 1;
    uVar44 = 0;
    do {
      uVar82 = piVar30[10];
      uVar36 = (ulong)uVar82;
      if (0 < (int)uVar82) {
        if (uVar82 < 9) {
          lVar39 = 0;
        }
        else {
          bVar45 = 0;
          bVar46 = 0;
          bVar47 = 0;
          bVar48 = 0;
          bVar49 = 0;
          bVar50 = 0;
          bVar51 = 0;
          bVar52 = 0;
          bVar53 = 0;
          bVar54 = 0;
          bVar55 = 0;
          bVar56 = 0;
          bVar57 = 0;
          bVar58 = 0;
          bVar59 = 0;
          bVar60 = 0;
          uVar41 = 8;
          if ((uVar82 & 7) != 0) {
            uVar41 = uVar36 & 7;
          }
          lVar39 = uVar36 - uVar41;
          auVar138._8_8_ = 0;
          auVar138._0_8_ = uVar44;
          lVar37 = lVar39;
          piVar14 = piVar30;
          do {
            auVar145._0_4_ = piVar14[0x10];
            auVar123._0_4_ = piVar14[0x20];
            lVar37 = lVar37 + -8;
            auVar145._4_4_ = piVar14[0x14];
            auVar123._4_4_ = piVar14[0x24];
            auVar145._8_4_ = piVar14[0x18];
            auVar123._8_4_ = piVar14[0x28];
            auVar145._12_4_ = piVar14[0x1c];
            auVar123._12_4_ = piVar14[0x2c];
            iVar131 = -(uint)(0x1f < auVar145._0_4_);
            iVar133 = -(uint)(0x1f < auVar145._4_4_);
            iVar134 = -(uint)(0x1f < auVar145._8_4_);
            iVar135 = -(uint)(0x1f < auVar145._12_4_);
            iVar136 = -(uint)(0x1f < auVar123._0_4_);
            iVar139 = -(uint)(0x1f < auVar123._4_4_);
            iVar140 = -(uint)(0x1f < auVar123._8_4_);
            iVar141 = -(uint)(0x1f < auVar123._12_4_);
            auVar145 = NEON_ushl(auVar86,auVar145,4);
            auVar123 = NEON_ushl(auVar86,auVar123,4);
            auVar143[0] = (byte)iVar131 | auVar145[0] | auVar138[0];
            auVar143[1] = (byte)((uint)iVar131 >> 8) | auVar145[1] | auVar138[1];
            auVar143[2] = (byte)((uint)iVar131 >> 0x10) | auVar145[2] | auVar138[2];
            auVar143[3] = (byte)((uint)iVar131 >> 0x18) | auVar145[3] | auVar138[3];
            auVar143[4] = (byte)iVar133 | auVar145[4] | auVar138[4];
            auVar143[5] = (byte)((uint)iVar133 >> 8) | auVar145[5] | auVar138[5];
            auVar143[6] = (byte)((uint)iVar133 >> 0x10) | auVar145[6] | auVar138[6];
            auVar143[7] = (byte)((uint)iVar133 >> 0x18) | auVar145[7] | auVar138[7];
            auVar143[8] = (byte)iVar134 | auVar145[8] | auVar138[8];
            auVar143[9] = (byte)((uint)iVar134 >> 8) | auVar145[9] | auVar138[9];
            auVar143[10] = (byte)((uint)iVar134 >> 0x10) | auVar145[10] | auVar138[10];
            auVar143[0xb] = (byte)((uint)iVar134 >> 0x18) | auVar145[0xb] | auVar138[0xb];
            auVar143[0xc] = (byte)iVar135 | auVar145[0xc] | auVar138[0xc];
            auVar143[0xd] = (byte)((uint)iVar135 >> 8) | auVar145[0xd] | auVar138[0xd];
            auVar143[0xe] = (byte)((uint)iVar135 >> 0x10) | auVar145[0xe] | auVar138[0xe];
            auVar143[0xf] = (byte)((uint)iVar135 >> 0x18) | auVar145[0xf] | auVar138[0xf];
            bVar45 = (byte)iVar136 | auVar123[0] | bVar45;
            bVar46 = (byte)((uint)iVar136 >> 8) | auVar123[1] | bVar46;
            bVar47 = (byte)((uint)iVar136 >> 0x10) | auVar123[2] | bVar47;
            bVar48 = (byte)((uint)iVar136 >> 0x18) | auVar123[3] | bVar48;
            bVar49 = (byte)iVar139 | auVar123[4] | bVar49;
            bVar50 = (byte)((uint)iVar139 >> 8) | auVar123[5] | bVar50;
            bVar51 = (byte)((uint)iVar139 >> 0x10) | auVar123[6] | bVar51;
            bVar52 = (byte)((uint)iVar139 >> 0x18) | auVar123[7] | bVar52;
            bVar53 = (byte)iVar140 | auVar123[8] | bVar53;
            bVar54 = (byte)((uint)iVar140 >> 8) | auVar123[9] | bVar54;
            bVar55 = (byte)((uint)iVar140 >> 0x10) | auVar123[10] | bVar55;
            bVar56 = (byte)((uint)iVar140 >> 0x18) | auVar123[0xb] | bVar56;
            bVar57 = (byte)iVar141 | auVar123[0xc] | bVar57;
            bVar58 = (byte)((uint)iVar141 >> 8) | auVar123[0xd] | bVar58;
            bVar59 = (byte)((uint)iVar141 >> 0x10) | auVar123[0xe] | bVar59;
            bVar60 = (byte)((uint)iVar141 >> 0x18) | auVar123[0xf] | bVar60;
            auVar138 = auVar143;
            piVar14 = piVar14 + 0x20;
          } while (lVar37 != 0);
          auVar83[0] = bVar45 | auVar143[0];
          auVar83[1] = bVar46 | auVar143[1];
          auVar83[2] = bVar47 | auVar143[2];
          auVar83[3] = bVar48 | auVar143[3];
          auVar83[4] = bVar49 | auVar143[4];
          auVar83[5] = bVar50 | auVar143[5];
          auVar83[6] = bVar51 | auVar143[6];
          auVar83[7] = bVar52 | auVar143[7];
          auVar83[8] = bVar53 | auVar143[8];
          auVar83[9] = bVar54 | auVar143[9];
          auVar83[10] = bVar55 | auVar143[10];
          auVar83[0xb] = bVar56 | auVar143[0xb];
          auVar83[0xc] = bVar57 | auVar143[0xc];
          auVar83[0xd] = bVar58 | auVar143[0xd];
          auVar83[0xe] = bVar59 | auVar143[0xe];
          auVar83[0xf] = bVar60 | auVar143[0xf];
          auVar138 = NEON_ext(auVar83,auVar83,8,1);
          uVar82 = CONCAT13(auVar83[3] | auVar138[3],
                            CONCAT12(auVar83[2] | auVar138[2],
                                     CONCAT11(auVar83[1] | auVar138[1],auVar83[0] | auVar138[0])));
          uVar44 = (ulong)(uVar82 | (uint)(CONCAT17(auVar83[7] | auVar138[7],
                                                    CONCAT16(auVar83[6] | auVar138[6],
                                                             CONCAT15(auVar83[5] | auVar138[5],
                                                                      CONCAT14(auVar83[4] |
                                                                               auVar138[4],uVar82)))
                                                   ) >> 0x20));
        }
        lVar37 = uVar36 - lVar39;
        puVar40 = (uint *)(piVar30 + lVar39 * 4 + 0x10);
        do {
          uVar82 = 1 << (ulong)(*puVar40 & 0x1f);
          if (0x1f < (int)*puVar40) {
            uVar82 = 0xffffffff;
          }
          lVar37 = lVar37 + -1;
          uVar44 = (ulong)(uVar82 | (uint)uVar44);
          puVar40 = puVar40 + 4;
        } while (lVar37 != 0);
      }
      piVar30 = *(int **)(piVar30 + 2);
    } while (piVar30 != (int *)0x0);
  }
  lVar37 = param_2[0xc];
  pbVar31 = (byte *)*param_2;
  puVar40 = (uint *)(lVar37 + 0x50);
  if (*(long *)(lVar37 + 0x60) == 0) {
    uVar82 = *(uint *)(lVar37 + 0x54);
  }
  else {
    bVar45 = *pbVar31;
    if (bVar45 == 0) {
      uVar82 = 0;
    }
    else {
      uVar82 = 0;
      pbVar42 = pbVar31;
      do {
        pbVar42 = pbVar42 + 1;
        uVar36 = (ulong)bVar45;
        bVar45 = *pbVar42;
        uVar82 = (uVar82 + (byte)sqlite3UpperToLower[uVar36]) * -0x61c8864f;
      } while (bVar45 != 0);
    }
    uVar2 = *puVar40;
    uVar4 = 0;
    if (uVar2 != 0) {
      uVar4 = uVar82 / uVar2;
    }
    puVar40 = (uint *)(*(long *)(lVar37 + 0x60) + (ulong)(uVar82 - uVar4 * uVar2) * 0x10);
    uVar82 = *puVar40;
  }
  if (uVar82 != 0) {
    puVar35 = (undefined1 *)(puVar40 + 2);
LAB_010d81f8:
    puVar35 = *(undefined1 **)puVar35;
    uVar82 = uVar82 - 1;
    pbVar42 = *(byte **)((long)puVar35 + 0x18);
    pbVar43 = pbVar31;
    do {
      bVar45 = *pbVar42;
      if (bVar45 == *pbVar43) {
        if (bVar45 == 0) goto LAB_010d801c;
      }
      else if (sqlite3UpperToLower[bVar45] != sqlite3UpperToLower[*pbVar43]) goto LAB_010d823c;
      pbVar42 = pbVar42 + 1;
      pbVar43 = pbVar43 + 1;
    } while( true );
  }
  puVar35 = findElementWithHash_nullElement;
LAB_010d801c:
  lVar37 = *(long *)((long)puVar35 + 0x10);
  do {
    if (lVar37 == 0) {
      return uVar44;
    }
    uVar82 = (uint)uVar44;
    local_48 = 0;
    sqlite3FkLocateIndex(param_1,param_2,lVar37,&local_48,0);
    if (local_48 != 0) {
      uVar3 = *(ushort *)(local_48 + 0x5e);
      uVar36 = (ulong)uVar3;
      if (uVar3 != 0) {
        lVar39 = *(long *)(local_48 + 8);
        if (uVar3 < 4) {
          uVar34 = 0;
        }
        else {
          if (uVar3 < 0x10) {
            uVar41 = 0;
          }
          else {
            bVar45 = 0;
            bVar46 = 0;
            bVar47 = 0;
            bVar48 = 0;
            bVar49 = 0;
            bVar50 = 0;
            bVar51 = 0;
            bVar52 = 0;
            bVar53 = 0;
            bVar54 = 0;
            bVar55 = 0;
            bVar56 = 0;
            bVar57 = 0;
            bVar58 = 0;
            bVar59 = 0;
            bVar60 = 0;
            auVar84 = ZEXT816(0);
            auVar102 = ZEXT816(0);
            uVar34 = uVar36 & 0xfff0;
            puVar33 = (ushort *)(lVar39 + 0x10);
            uVar41 = uVar36 & 0xfff0;
            auVar63._8_8_ = 0;
            auVar63._0_8_ = uVar44;
            do {
              puVar1 = puVar33 + -8;
              puVar15 = puVar33 + -7;
              puVar16 = puVar33 + -6;
              puVar17 = puVar33 + -5;
              puVar18 = puVar33 + -4;
              puVar19 = puVar33 + -3;
              puVar20 = puVar33 + -2;
              puVar21 = puVar33 + -1;
              uVar22 = *puVar33;
              puVar23 = puVar33 + 1;
              puVar24 = puVar33 + 2;
              puVar25 = puVar33 + 3;
              puVar26 = puVar33 + 4;
              puVar27 = puVar33 + 5;
              puVar28 = puVar33 + 6;
              puVar29 = puVar33 + 7;
              uVar41 = uVar41 - 0x10;
              puVar33 = puVar33 + 0x10;
              auVar132._2_2_ = 0;
              auVar132._0_2_ = *puVar18;
              auVar132._4_2_ = *puVar19;
              auVar132._6_2_ = 0;
              auVar132._8_2_ = *puVar20;
              auVar132._10_2_ = 0;
              auVar132._12_2_ = *puVar21;
              auVar132._14_2_ = 0;
              auVar137._2_2_ = 0;
              auVar137._0_2_ = *puVar1;
              auVar137._4_2_ = *puVar15;
              auVar137._6_2_ = 0;
              auVar137._8_2_ = *puVar16;
              auVar137._10_2_ = 0;
              auVar137._12_2_ = *puVar17;
              auVar137._14_2_ = 0;
              auVar142._2_2_ = 0;
              auVar142._0_2_ = uVar22;
              auVar142._4_2_ = *puVar23;
              auVar142._6_2_ = 0;
              auVar142._8_2_ = *puVar24;
              auVar142._10_2_ = 0;
              auVar142._12_2_ = *puVar25;
              auVar142._14_2_ = 0;
              auVar144._2_2_ = 0;
              auVar144._0_2_ = *puVar26;
              auVar144._4_2_ = *puVar27;
              auVar144._6_2_ = 0;
              auVar144._8_2_ = *puVar28;
              auVar144._10_2_ = 0;
              auVar144._12_2_ = *puVar29;
              auVar144._14_2_ = 0;
              sVar66 = -(ushort)(0x1f < (short)*puVar1);
              sVar69 = -(ushort)(0x1f < (short)*puVar15);
              sVar72 = -(ushort)(0x1f < (short)*puVar16);
              sVar61 = -(ushort)(0x1f < (short)*puVar17);
              sVar118 = -(ushort)(0x1f < (short)*puVar18);
              sVar119 = -(ushort)(0x1f < (short)*puVar19);
              sVar120 = -(ushort)(0x1f < (short)*puVar20);
              sVar121 = -(ushort)(0x1f < (short)*puVar21);
              sVar122 = -(ushort)(0x1f < (short)uVar22);
              sVar124 = -(ushort)(0x1f < (short)*puVar23);
              sVar125 = -(ushort)(0x1f < (short)*puVar24);
              sVar126 = -(ushort)(0x1f < (short)*puVar25);
              sVar127 = -(ushort)(0x1f < (short)*puVar26);
              sVar128 = -(ushort)(0x1f < (short)*puVar27);
              sVar129 = -(ushort)(0x1f < (short)*puVar28);
              sVar130 = -(ushort)(0x1f < (short)*puVar29);
              auVar10._8_4_ = 1;
              auVar10._0_8_ = 0x100000001;
              auVar10._12_4_ = 1;
              auVar86 = NEON_ushl(auVar10,auVar132,4);
              auVar11._8_4_ = 1;
              auVar11._0_8_ = 0x100000001;
              auVar11._12_4_ = 1;
              auVar138 = NEON_ushl(auVar11,auVar137,4);
              auVar12._8_4_ = 1;
              auVar12._0_8_ = 0x100000001;
              auVar12._12_4_ = 1;
              auVar143 = NEON_ushl(auVar12,auVar142,4);
              auVar13._8_4_ = 1;
              auVar13._0_8_ = 0x100000001;
              auVar13._12_4_ = 1;
              auVar145 = NEON_ushl(auVar13,auVar144,4);
              bVar87 = auVar84[1];
              bVar88 = auVar84[2];
              bVar89 = auVar84[3];
              bVar90 = auVar84[4];
              bVar91 = auVar84[5];
              bVar92 = auVar84[6];
              bVar93 = auVar84[7];
              bVar94 = auVar84[8];
              bVar95 = auVar84[9];
              bVar96 = auVar84[10];
              bVar97 = auVar84[0xb];
              bVar98 = auVar84[0xc];
              bVar99 = auVar84[0xd];
              bVar100 = auVar84[0xe];
              bVar101 = auVar84[0xf];
              bVar64 = auVar63[1];
              bVar65 = auVar63[2];
              bVar67 = auVar63[3];
              bVar68 = auVar63[4];
              bVar70 = auVar63[5];
              bVar71 = auVar63[6];
              bVar73 = auVar63[7];
              bVar74 = auVar63[8];
              bVar75 = auVar63[9];
              bVar76 = auVar63[10];
              bVar77 = auVar63[0xb];
              bVar78 = auVar63[0xc];
              bVar79 = auVar63[0xd];
              bVar80 = auVar63[0xe];
              bVar81 = auVar63[0xf];
              bVar103 = auVar102[1];
              bVar104 = auVar102[2];
              bVar105 = auVar102[3];
              bVar106 = auVar102[4];
              bVar107 = auVar102[5];
              bVar108 = auVar102[6];
              bVar109 = auVar102[7];
              bVar110 = auVar102[8];
              bVar111 = auVar102[9];
              bVar112 = auVar102[10];
              bVar113 = auVar102[0xb];
              bVar114 = auVar102[0xc];
              bVar115 = auVar102[0xd];
              bVar116 = auVar102[0xe];
              bVar117 = auVar102[0xf];
              auVar84[0] = (byte)sVar118 | auVar86[0] | auVar84[0];
              auVar84[1] = (byte)((ushort)sVar118 >> 8) | auVar86[1] | bVar87;
              auVar84[2] = (byte)((uint)(int)sVar118 >> 0x10) | auVar86[2] | bVar88;
              auVar84[3] = (byte)((uint)(int)sVar118 >> 0x18) | auVar86[3] | bVar89;
              auVar84[4] = (byte)sVar119 | auVar86[4] | bVar90;
              auVar84[5] = (byte)((ushort)sVar119 >> 8) | auVar86[5] | bVar91;
              auVar84[6] = (byte)((uint)(int)sVar119 >> 0x10) | auVar86[6] | bVar92;
              auVar84[7] = (byte)((uint)(int)sVar119 >> 0x18) | auVar86[7] | bVar93;
              auVar84[8] = (byte)sVar120 | auVar86[8] | bVar94;
              auVar84[9] = (byte)((ushort)sVar120 >> 8) | auVar86[9] | bVar95;
              auVar84[10] = (byte)((uint)(int)sVar120 >> 0x10) | auVar86[10] | bVar96;
              auVar84[0xb] = (byte)((uint)(int)sVar120 >> 0x18) | auVar86[0xb] | bVar97;
              auVar84[0xc] = (byte)sVar121 | auVar86[0xc] | bVar98;
              auVar84[0xd] = (byte)((ushort)sVar121 >> 8) | auVar86[0xd] | bVar99;
              auVar84[0xe] = (byte)((uint)(int)sVar121 >> 0x10) | auVar86[0xe] | bVar100;
              auVar84[0xf] = (byte)((uint)(int)sVar121 >> 0x18) | auVar86[0xf] | bVar101;
              auVar63[0] = (byte)sVar66 | auVar138[0] | auVar63[0];
              auVar63[1] = (byte)((ushort)sVar66 >> 8) | auVar138[1] | bVar64;
              auVar63[2] = (byte)((uint)(int)sVar66 >> 0x10) | auVar138[2] | bVar65;
              auVar63[3] = (byte)((uint)(int)sVar66 >> 0x18) | auVar138[3] | bVar67;
              auVar63[4] = (byte)sVar69 | auVar138[4] | bVar68;
              auVar63[5] = (byte)((ushort)sVar69 >> 8) | auVar138[5] | bVar70;
              auVar63[6] = (byte)((uint)(int)sVar69 >> 0x10) | auVar138[6] | bVar71;
              auVar63[7] = (byte)((uint)(int)sVar69 >> 0x18) | auVar138[7] | bVar73;
              auVar63[8] = (byte)sVar72 | auVar138[8] | bVar74;
              auVar63[9] = (byte)((ushort)sVar72 >> 8) | auVar138[9] | bVar75;
              auVar63[10] = (byte)((uint)(int)sVar72 >> 0x10) | auVar138[10] | bVar76;
              auVar63[0xb] = (byte)((uint)(int)sVar72 >> 0x18) | auVar138[0xb] | bVar77;
              auVar63[0xc] = (byte)sVar61 | auVar138[0xc] | bVar78;
              auVar63[0xd] = (byte)((ushort)sVar61 >> 8) | auVar138[0xd] | bVar79;
              auVar63[0xe] = (byte)((uint)(int)sVar61 >> 0x10) | auVar138[0xe] | bVar80;
              auVar63[0xf] = (byte)((uint)(int)sVar61 >> 0x18) | auVar138[0xf] | bVar81;
              bVar45 = (byte)sVar122 | auVar143[0] | bVar45;
              bVar46 = (byte)((ushort)sVar122 >> 8) | auVar143[1] | bVar46;
              bVar47 = (byte)((uint)(int)sVar122 >> 0x10) | auVar143[2] | bVar47;
              bVar48 = (byte)((uint)(int)sVar122 >> 0x18) | auVar143[3] | bVar48;
              bVar49 = (byte)sVar124 | auVar143[4] | bVar49;
              bVar50 = (byte)((ushort)sVar124 >> 8) | auVar143[5] | bVar50;
              bVar51 = (byte)((uint)(int)sVar124 >> 0x10) | auVar143[6] | bVar51;
              bVar52 = (byte)((uint)(int)sVar124 >> 0x18) | auVar143[7] | bVar52;
              bVar53 = (byte)sVar125 | auVar143[8] | bVar53;
              bVar54 = (byte)((ushort)sVar125 >> 8) | auVar143[9] | bVar54;
              bVar55 = (byte)((uint)(int)sVar125 >> 0x10) | auVar143[10] | bVar55;
              bVar56 = (byte)((uint)(int)sVar125 >> 0x18) | auVar143[0xb] | bVar56;
              bVar57 = (byte)sVar126 | auVar143[0xc] | bVar57;
              bVar58 = (byte)((ushort)sVar126 >> 8) | auVar143[0xd] | bVar58;
              bVar59 = (byte)((uint)(int)sVar126 >> 0x10) | auVar143[0xe] | bVar59;
              bVar60 = (byte)((uint)(int)sVar126 >> 0x18) | auVar143[0xf] | bVar60;
              auVar102[0] = (byte)sVar127 | auVar145[0] | auVar102[0];
              auVar102[1] = (byte)((ushort)sVar127 >> 8) | auVar145[1] | bVar103;
              auVar102[2] = (byte)((uint)(int)sVar127 >> 0x10) | auVar145[2] | bVar104;
              auVar102[3] = (byte)((uint)(int)sVar127 >> 0x18) | auVar145[3] | bVar105;
              auVar102[4] = (byte)sVar128 | auVar145[4] | bVar106;
              auVar102[5] = (byte)((ushort)sVar128 >> 8) | auVar145[5] | bVar107;
              auVar102[6] = (byte)((uint)(int)sVar128 >> 0x10) | auVar145[6] | bVar108;
              auVar102[7] = (byte)((uint)(int)sVar128 >> 0x18) | auVar145[7] | bVar109;
              auVar102[8] = (byte)sVar129 | auVar145[8] | bVar110;
              auVar102[9] = (byte)((ushort)sVar129 >> 8) | auVar145[9] | bVar111;
              auVar102[10] = (byte)((uint)(int)sVar129 >> 0x10) | auVar145[10] | bVar112;
              auVar102[0xb] = (byte)((uint)(int)sVar129 >> 0x18) | auVar145[0xb] | bVar113;
              auVar102[0xc] = (byte)sVar130 | auVar145[0xc] | bVar114;
              auVar102[0xd] = (byte)((ushort)sVar130 >> 8) | auVar145[0xd] | bVar115;
              auVar102[0xe] = (byte)((uint)(int)sVar130 >> 0x10) | auVar145[0xe] | bVar116;
              auVar102[0xf] = (byte)((uint)(int)sVar130 >> 0x18) | auVar145[0xf] | bVar117;
            } while (uVar41 != 0);
            bVar45 = bVar45 | auVar63[0] | auVar102[0] | auVar84[0];
            bVar46 = bVar46 | auVar63[1] | auVar102[1] | auVar84[1];
            bVar47 = bVar47 | auVar63[2] | auVar102[2] | auVar84[2];
            bVar48 = bVar48 | auVar63[3] | auVar102[3] | auVar84[3];
            bVar49 = bVar49 | auVar63[4] | auVar102[4] | auVar84[4];
            bVar50 = bVar50 | auVar63[5] | auVar102[5] | auVar84[5];
            bVar51 = bVar51 | auVar63[6] | auVar102[6] | auVar84[6];
            bVar52 = bVar52 | auVar63[7] | auVar102[7] | auVar84[7];
            bVar53 = bVar53 | auVar63[8] | auVar102[8] | auVar84[8];
            bVar54 = bVar54 | auVar63[9] | auVar102[9] | auVar84[9];
            bVar55 = bVar55 | auVar63[10] | auVar102[10] | auVar84[10];
            bVar56 = bVar56 | auVar63[0xb] | auVar102[0xb] | auVar84[0xb];
            bVar57 = bVar57 | auVar63[0xc] | auVar102[0xc] | auVar84[0xc];
            bVar58 = bVar58 | auVar63[0xd] | auVar102[0xd] | auVar84[0xd];
            bVar59 = bVar59 | auVar63[0xe] | auVar102[0xe] | auVar84[0xe];
            bVar60 = bVar60 | auVar63[0xf] | auVar102[0xf] | auVar84[0xf];
            auVar7[1] = bVar46;
            auVar7[0] = bVar45;
            auVar7[2] = bVar47;
            auVar7[3] = bVar48;
            auVar7[4] = bVar49;
            auVar7[5] = bVar50;
            auVar7[6] = bVar51;
            auVar7[7] = bVar52;
            auVar7[8] = bVar53;
            auVar7[9] = bVar54;
            auVar7[10] = bVar55;
            auVar7[0xb] = bVar56;
            auVar7[0xc] = bVar57;
            auVar7[0xd] = bVar58;
            auVar7[0xe] = bVar59;
            auVar7[0xf] = bVar60;
            auVar8[1] = bVar46;
            auVar8[0] = bVar45;
            auVar8[2] = bVar47;
            auVar8[3] = bVar48;
            auVar8[4] = bVar49;
            auVar8[5] = bVar50;
            auVar8[6] = bVar51;
            auVar8[7] = bVar52;
            auVar8[8] = bVar53;
            auVar8[9] = bVar54;
            auVar8[10] = bVar55;
            auVar8[0xb] = bVar56;
            auVar8[0xc] = bVar57;
            auVar8[0xd] = bVar58;
            auVar8[0xe] = bVar59;
            auVar8[0xf] = bVar60;
            auVar86 = NEON_ext(auVar7,auVar8,8,1);
            uVar82 = CONCAT13(bVar48 | auVar86[3],
                              CONCAT12(bVar47 | auVar86[2],
                                       CONCAT11(bVar46 | auVar86[1],bVar45 | auVar86[0])));
            uVar82 = uVar82 | (uint)(CONCAT17(bVar52 | auVar86[7],
                                              CONCAT16(bVar51 | auVar86[6],
                                                       CONCAT15(bVar50 | auVar86[5],
                                                                CONCAT14(bVar49 | auVar86[4],uVar82)
                                                               ))) >> 0x20);
            uVar44 = (ulong)uVar82;
            if (uVar34 == uVar36) goto LAB_010d8030;
            uVar41 = uVar34;
            if ((uVar3 & 0xc) == 0) goto LAB_010d81a0;
          }
          bVar49 = 0;
          bVar50 = 0;
          bVar51 = 0;
          bVar52 = 0;
          bVar53 = 0;
          bVar54 = 0;
          bVar55 = 0;
          bVar56 = 0;
          bVar57 = 0;
          bVar58 = 0;
          bVar59 = 0;
          bVar60 = 0;
          uVar34 = uVar36 & 0xfffc;
          lVar32 = uVar41 - uVar34;
          bVar45 = (byte)uVar82;
          bVar46 = (byte)(uVar82 >> 8);
          bVar47 = (byte)(uVar82 >> 0x10);
          bVar48 = (byte)(uVar82 >> 0x18);
          puVar38 = (undefined8 *)(lVar39 + uVar41 * 2);
          do {
            uVar62 = *puVar38;
            lVar32 = lVar32 + 4;
            auVar85._2_2_ = 0;
            auVar85._0_2_ = (ushort)uVar62;
            sVar66 = (short)((ulong)uVar62 >> 0x10);
            auVar85._4_2_ = sVar66;
            auVar85._6_2_ = 0;
            sVar69 = (short)((ulong)uVar62 >> 0x20);
            auVar85._8_2_ = sVar69;
            auVar85._10_2_ = 0;
            sVar72 = (short)((ulong)uVar62 >> 0x30);
            auVar85._12_2_ = sVar72;
            auVar85._14_2_ = 0;
            sVar61 = -(ushort)(0x1f < (short)(ushort)uVar62);
            sVar66 = -(ushort)(0x1f < sVar66);
            sVar69 = -(ushort)(0x1f < sVar69);
            sVar72 = -(ushort)(0x1f < sVar72);
            auVar9._8_4_ = 1;
            auVar9._0_8_ = 0x100000001;
            auVar9._12_4_ = 1;
            auVar86 = NEON_ushl(auVar9,auVar85,4);
            bVar45 = (byte)sVar61 | auVar86[0] | bVar45;
            bVar46 = (byte)((ushort)sVar61 >> 8) | auVar86[1] | bVar46;
            bVar47 = (byte)((uint)(int)sVar61 >> 0x10) | auVar86[2] | bVar47;
            bVar48 = (byte)((uint)(int)sVar61 >> 0x18) | auVar86[3] | bVar48;
            bVar49 = (byte)sVar66 | auVar86[4] | bVar49;
            bVar50 = (byte)((ushort)sVar66 >> 8) | auVar86[5] | bVar50;
            bVar51 = (byte)((uint)(int)sVar66 >> 0x10) | auVar86[6] | bVar51;
            bVar52 = (byte)((uint)(int)sVar66 >> 0x18) | auVar86[7] | bVar52;
            bVar53 = (byte)sVar69 | auVar86[8] | bVar53;
            bVar54 = (byte)((ushort)sVar69 >> 8) | auVar86[9] | bVar54;
            bVar55 = (byte)((uint)(int)sVar69 >> 0x10) | auVar86[10] | bVar55;
            bVar56 = (byte)((uint)(int)sVar69 >> 0x18) | auVar86[0xb] | bVar56;
            bVar57 = (byte)sVar72 | auVar86[0xc] | bVar57;
            bVar58 = (byte)((ushort)sVar72 >> 8) | auVar86[0xd] | bVar58;
            bVar59 = (byte)((uint)(int)sVar72 >> 0x10) | auVar86[0xe] | bVar59;
            bVar60 = (byte)((uint)(int)sVar72 >> 0x18) | auVar86[0xf] | bVar60;
            puVar38 = puVar38 + 1;
          } while (lVar32 != 0);
          auVar5[1] = bVar46;
          auVar5[0] = bVar45;
          auVar5[2] = bVar47;
          auVar5[3] = bVar48;
          auVar5[4] = bVar49;
          auVar5[5] = bVar50;
          auVar5[6] = bVar51;
          auVar5[7] = bVar52;
          auVar5[8] = bVar53;
          auVar5[9] = bVar54;
          auVar5[10] = bVar55;
          auVar5[0xb] = bVar56;
          auVar5[0xc] = bVar57;
          auVar5[0xd] = bVar58;
          auVar5[0xe] = bVar59;
          auVar5[0xf] = bVar60;
          auVar6[1] = bVar46;
          auVar6[0] = bVar45;
          auVar6[2] = bVar47;
          auVar6[3] = bVar48;
          auVar6[4] = bVar49;
          auVar6[5] = bVar50;
          auVar6[6] = bVar51;
          auVar6[7] = bVar52;
          auVar6[8] = bVar53;
          auVar6[9] = bVar54;
          auVar6[10] = bVar55;
          auVar6[0xb] = bVar56;
          auVar6[0xc] = bVar57;
          auVar6[0xd] = bVar58;
          auVar6[0xe] = bVar59;
          auVar6[0xf] = bVar60;
          auVar86 = NEON_ext(auVar5,auVar6,8,1);
          uVar82 = CONCAT13(bVar48 | auVar86[3],
                            CONCAT12(bVar47 | auVar86[2],
                                     CONCAT11(bVar46 | auVar86[1],bVar45 | auVar86[0])));
          uVar44 = (ulong)(uVar82 | (uint)(CONCAT17(bVar52 | auVar86[7],
                                                    CONCAT16(bVar51 | auVar86[6],
                                                             CONCAT15(bVar50 | auVar86[5],
                                                                      CONCAT14(bVar49 | auVar86[4],
                                                                               uVar82)))) >> 0x20));
          if (uVar34 == uVar36) goto LAB_010d8030;
        }
LAB_010d81a0:
        lVar32 = uVar36 - uVar34;
        puVar33 = (ushort *)(lVar39 + uVar34 * 2);
        do {
          uVar82 = 1 << (ulong)(*puVar33 & 0x1f);
          if (0x1f < (short)*puVar33) {
            uVar82 = 0xffffffff;
          }
          lVar32 = lVar32 + -1;
          uVar44 = (ulong)(uVar82 | (uint)uVar44);
          puVar33 = puVar33 + 1;
        } while (lVar32 != 0);
      }
    }
LAB_010d8030:
    lVar37 = *(long *)(lVar37 + 0x18);
  } while( true );
LAB_010d823c:
  if (uVar82 == 0) goto code_r0x010d8240;
  goto LAB_010d81f8;
code_r0x010d8240:
  puVar35 = findElementWithHash_nullElement;
  goto LAB_010d801c;
}

