
void selectInnerLoop(long param_1,long param_2,int param_3,long *param_4,long param_5,byte *param_6,
                    undefined4 param_7,undefined4 param_8)

{
  uint *puVar1;
  uint *puVar2;
  short *psVar3;
  uint *puVar4;
  uint *puVar5;
  uint *puVar6;
  uint *puVar7;
  uint *puVar8;
  uint *puVar9;
  uint *puVar10;
  int iVar11;
  byte bVar12;
  undefined1 uVar13;
  uint uVar14;
  bool bVar15;
  undefined4 uVar16;
  int iVar17;
  uint *puVar18;
  uint uVar19;
  long lVar20;
  ulong uVar21;
  long lVar22;
  int iVar23;
  undefined4 *puVar24;
  int *piVar25;
  ulong uVar26;
  undefined8 *puVar27;
  undefined1 *puVar28;
  uint *puVar29;
  int iVar30;
  uint *puVar31;
  uint *puVar32;
  uint *puVar33;
  uint *puVar34;
  uint *puVar35;
  uint *puVar36;
  long *plVar37;
  uint uVar38;
  char cVar39;
  long *plVar40;
  uint uVar41;
  int iVar42;
  int iVar43;
  int iVar44;
  ushort uVar45;
  byte bVar49;
  int iVar46;
  byte bVar50;
  byte bVar52;
  undefined7 uVar47;
  int iVar51;
  ulong uVar48;
  int iVar53;
  int iVar54;
  byte bVar56;
  byte bVar57;
  byte bVar58;
  byte bVar59;
  undefined8 uVar55;
  byte bVar60;
  int iVar61;
  int iVar62;
  int iVar63;
  int iVar64;
  int iVar65;
  int iVar66;
  int iVar67;
  int iVar68;
  byte bVar69;
  byte bVar71;
  byte bVar72;
  byte bVar73;
  byte bVar74;
  byte bVar75;
  byte bVar76;
  undefined8 uVar70;
  byte bVar77;
  short sVar78;
  short sVar79;
  short sVar80;
  short sVar81;
  short sVar82;
  short sVar83;
  short sVar84;
  short sVar85;
  short sVar86;
  short sVar87;
  short sVar88;
  short sVar89;
  short sVar90;
  short sVar91;
  short sVar92;
  short sVar93;
  int local_68;
  undefined1 local_64;
  
  if (param_5 == 0) {
    cVar39 = '\0';
    plVar37 = *(long **)(param_1 + 0x10);
    if (param_4 == (long *)0x0) goto LAB_010bd7c8;
LAB_010bd7ac:
    plVar40 = (long *)0x0;
    if (*param_4 != 0) {
      plVar40 = param_4;
    }
  }
  else {
    cVar39 = *(char *)(param_5 + 1);
    plVar37 = *(long **)(param_1 + 0x10);
    if (param_4 != (long *)0x0) goto LAB_010bd7ac;
LAB_010bd7c8:
    plVar40 = (long *)0x0;
  }
  iVar11 = *(int *)(param_6 + 4);
  bVar12 = *param_6;
  uVar38 = (uint)bVar12;
  if (((plVar40 == (long *)0x0) && (cVar39 == '\0')) &&
     (iVar17 = *(int *)(param_2 + 0xc), 0 < iVar17)) {
    iVar23 = (int)plVar37[0x13];
    if (iVar23 < *(int *)((long)plVar37 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar23 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar23 + 1;
      *puVar24 = 0x31;
      puVar24[1] = iVar17;
      *(undefined8 *)(puVar24 + 4) = 0;
      puVar24[2] = param_7;
      puVar24[3] = 1;
    }
    else {
      growOp3(plVar37,0x31,iVar17,param_7,1);
    }
  }
  puVar18 = *(uint **)(param_2 + 0x20);
  iVar17 = *(int *)(param_6 + 0xc);
  uVar41 = *puVar18;
  if (iVar17 == 0) {
    if (plVar40 == (long *)0x0) {
      iVar42 = *(int *)(param_1 + 0x38);
      iVar23 = 0;
    }
    else {
      iVar23 = *(int *)*plVar40 + ((*(byte *)((long)plVar40 + 0x24) ^ 0xffffffff) & 1);
      iVar42 = iVar23 + *(int *)(param_1 + 0x38);
    }
    iVar17 = iVar42 + 1;
    *(int *)(param_6 + 0xc) = iVar17;
LAB_010bd8bc:
    *(uint *)(param_1 + 0x38) = iVar42 + uVar41;
  }
  else {
    iVar42 = *(int *)(param_1 + 0x38);
    if (iVar42 < (int)(iVar17 + uVar41)) {
      iVar23 = 0;
      goto LAB_010bd8bc;
    }
    iVar23 = 0;
  }
  *(uint *)(param_6 + 0x10) = uVar41;
  iVar42 = iVar17;
  if (param_3 < 0) {
    uVar19 = 1;
    if ((1 < uVar38 - 9) && (uVar38 != 0xd)) {
      if (uVar38 == 3) goto LAB_010bd990;
      uVar19 = 0;
    }
    if (((plVar40 != (long *)0x0) && (cVar39 == '\0')) && ((uVar38 & 0xfffffffd) != 0xc)) {
      piVar25 = (int *)*plVar40;
      iVar30 = (int)plVar40[1];
      lVar20 = (long)iVar30;
      uVar19 = uVar19 | 0xc;
      iVar43 = *piVar25;
      uVar38 = uVar41;
      if (iVar30 < iVar43) {
        lVar22 = (long)iVar30 * 0x18 + 0x1c;
        do {
          iVar30 = iVar30 + 1;
          if (*(ushort *)((long)piVar25 + lVar22) != 0) {
            *(short *)(*(long *)(param_2 + 0x20) +
                       (ulong)(*(ushort *)((long)piVar25 + lVar22) - 1) * 0x18 + 0x1c) =
                 (short)iVar30 - (short)plVar40[1];
            piVar25 = (int *)*plVar40;
            iVar43 = *piVar25;
          }
          lVar20 = lVar20 + 1;
          lVar22 = lVar22 + 0x18;
        } while (lVar20 < iVar43);
        puVar18 = *(uint **)(param_2 + 0x20);
        uVar38 = *puVar18;
      }
      if (0 < (int)uVar38) {
        uVar21 = (ulong)uVar38;
        if (uVar38 < 4) {
          uVar26 = 0;
        }
        else {
          if (uVar38 < 0x10) {
            uVar48 = 0;
          }
          else {
            iVar30 = 0;
            iVar44 = 0;
            iVar46 = 0;
            iVar51 = 0;
            iVar53 = 0;
            iVar54 = 0;
            uVar55 = 0;
            iVar61 = 0;
            iVar62 = 0;
            iVar63 = 0;
            iVar64 = 0;
            uVar26 = uVar21 & 0x7ffffff0;
            iVar65 = 0;
            iVar66 = 0;
            iVar67 = 0;
            iVar68 = 0;
            uVar70 = 0;
            puVar29 = puVar18 + 0x31;
            uVar48 = uVar21 & 0x7ffffff0;
            iVar43 = 0;
            do {
              puVar2 = puVar29 + -0x2a;
              puVar1 = puVar29 + 6;
              puVar31 = puVar29 + -0x24;
              puVar4 = puVar29 + 0xc;
              uVar48 = uVar48 - 0x10;
              puVar32 = puVar29 + -0x1e;
              puVar5 = puVar29 + 0x12;
              puVar33 = puVar29 + -0x18;
              puVar6 = puVar29 + 0x18;
              puVar34 = puVar29 + -0x12;
              puVar7 = puVar29 + 0x1e;
              puVar35 = puVar29 + -0xc;
              puVar8 = puVar29 + 0x24;
              puVar36 = puVar29 + -6;
              puVar9 = puVar29 + 0x2a;
              puVar10 = puVar29 + 0x30;
              uVar14 = *puVar29;
              puVar29 = puVar29 + 0x60;
              sVar78 = -(ushort)((short)*puVar2 != 0);
              sVar79 = -(ushort)((short)*puVar31 != 0);
              sVar80 = -(ushort)((short)*puVar32 != 0);
              sVar81 = -(ushort)((short)*puVar33 != 0);
              sVar82 = -(ushort)((short)*puVar34 != 0);
              sVar83 = -(ushort)((short)*puVar35 != 0);
              sVar84 = -(ushort)((short)*puVar36 != 0);
              sVar85 = -(ushort)((short)uVar14 != 0);
              sVar86 = -(ushort)((short)*puVar1 != 0);
              sVar87 = -(ushort)((short)*puVar4 != 0);
              sVar88 = -(ushort)((short)*puVar5 != 0);
              sVar89 = -(ushort)((short)*puVar6 != 0);
              sVar90 = -(ushort)((short)*puVar7 != 0);
              sVar91 = -(ushort)((short)*puVar8 != 0);
              sVar92 = -(ushort)((short)*puVar9 != 0);
              sVar93 = -(ushort)((short)*puVar10 != 0);
              iVar61 = iVar61 + sVar82;
              iVar62 = iVar62 + sVar83;
              iVar63 = iVar63 + sVar84;
              iVar64 = iVar64 + sVar85;
              uVar41 = uVar41 + (int)sVar78;
              iVar43 = iVar43 + sVar79;
              iVar30 = iVar30 + sVar80;
              iVar44 = iVar44 + sVar81;
              iVar65 = iVar65 + sVar90;
              iVar66 = iVar66 + sVar91;
              iVar67 = iVar67 + sVar92;
              iVar68 = iVar68 + sVar93;
              iVar46 = iVar46 + sVar86;
              iVar51 = iVar51 + sVar87;
              iVar53 = iVar53 + sVar88;
              iVar54 = iVar54 + sVar89;
              bVar49 = (byte)uVar55 | (byte)sVar78;
              bVar50 = (byte)((ulong)uVar55 >> 8) | (byte)sVar79;
              bVar52 = (byte)((ulong)uVar55 >> 0x10) | (byte)sVar80;
              bVar56 = (byte)((ulong)uVar55 >> 0x18) | (byte)sVar81;
              bVar57 = (byte)((ulong)uVar55 >> 0x20) | (byte)sVar82;
              bVar58 = (byte)((ulong)uVar55 >> 0x28) | (byte)sVar83;
              bVar59 = (byte)((ulong)uVar55 >> 0x30) | (byte)sVar84;
              bVar60 = (byte)((ulong)uVar55 >> 0x38) | (byte)sVar85;
              uVar55 = CONCAT17(bVar60,CONCAT16(bVar59,CONCAT15(bVar58,CONCAT14(bVar57,CONCAT13(
                                                  bVar56,CONCAT12(bVar52,CONCAT11(bVar50,bVar49)))))
                                               ));
              bVar69 = (byte)uVar70 | (byte)sVar86;
              bVar71 = (byte)((ulong)uVar70 >> 8) | (byte)sVar87;
              bVar72 = (byte)((ulong)uVar70 >> 0x10) | (byte)sVar88;
              bVar73 = (byte)((ulong)uVar70 >> 0x18) | (byte)sVar89;
              bVar74 = (byte)((ulong)uVar70 >> 0x20) | (byte)sVar90;
              bVar75 = (byte)((ulong)uVar70 >> 0x28) | (byte)sVar91;
              bVar76 = (byte)((ulong)uVar70 >> 0x30) | (byte)sVar92;
              bVar77 = (byte)((ulong)uVar70 >> 0x38) | (byte)sVar93;
              uVar70 = CONCAT17(bVar77,CONCAT16(bVar76,CONCAT15(bVar75,CONCAT14(bVar74,CONCAT13(
                                                  bVar73,CONCAT12(bVar72,CONCAT11(bVar71,bVar69)))))
                                               ));
            } while (uVar48 != 0);
            uVar41 = iVar46 + uVar41 + iVar65 + iVar61 + iVar51 + iVar43 + iVar66 + iVar62 +
                     iVar53 + iVar30 + iVar67 + iVar63 + iVar54 + iVar44 + iVar68 + iVar64;
            uVar48 = CONCAT17(-((char)((bVar77 | bVar60) << 7) < '\0'),
                              CONCAT16(-((char)((bVar76 | bVar59) << 7) < '\0'),
                                       CONCAT15(-((char)((bVar75 | bVar58) << 7) < '\0'),
                                                CONCAT14(-((char)((bVar74 | bVar57) << 7) < '\0'),
                                                         CONCAT13(-((char)((bVar73 | bVar56) << 7) <
                                                                   '\0'),CONCAT12(-((char)((bVar72 |
                                                                                           bVar52) 
                                                  << 7) < '\0'),
                                                  CONCAT11(-((char)((bVar71 | bVar50) << 7) < '\0'),
                                                           -((char)((bVar69 | bVar49) << 7) < '\0'))
                                                  )))))) & 0x8040201008040201;
            if ((char)((char)uVar48 + (char)(uVar48 >> 8) + (char)(uVar48 >> 0x10) +
                       (char)(uVar48 >> 0x18) + (char)(uVar48 >> 0x20) + (char)(uVar48 >> 0x28) +
                       (char)(uVar48 >> 0x30) + (char)(uVar48 >> 0x38)) != '\0') {
              iVar42 = 0;
            }
            if (uVar26 == uVar21) goto LAB_010bdc58;
            uVar48 = uVar26;
            if ((uVar38 & 0xc) == 0) goto LAB_010bdc28;
          }
          iVar43 = 0;
          iVar30 = 0;
          bVar15 = iVar42 != iVar17;
          uVar47 = CONCAT16(bVar15,(uint6)CONCAT14(bVar15,(uint)CONCAT12(bVar15,(ushort)bVar15)));
          uVar26 = uVar21 & 0x7ffffffc;
          lVar20 = uVar48 - uVar26;
          iVar42 = 0;
          puVar29 = puVar18 + uVar48 * 6 + 0xd;
          do {
            puVar4 = puVar29 + -6;
            uVar38 = *puVar29;
            lVar20 = lVar20 + 4;
            puVar1 = puVar29 + 6;
            puVar2 = puVar29 + 0xc;
            puVar29 = puVar29 + 0x18;
            uVar45 = (ushort)(byte)((byte)uVar47 | ~-((short)*puVar4 == 0));
            bVar49 = (byte)((uint7)uVar47 >> 0x10) | ~-((short)uVar38 == 0);
            bVar50 = (byte)((uint7)uVar47 >> 0x20) | ~-((short)*puVar1 == 0);
            bVar52 = (byte)((uint7)uVar47 >> 0x30) | ~-((short)*puVar2 == 0);
            uVar47 = CONCAT16(bVar52,(uint6)CONCAT14(bVar50,(uint)CONCAT12(bVar49,uVar45)));
            uVar41 = uVar41 + (int)(short)-(ushort)((short)*puVar4 != 0);
            iVar42 = iVar42 + (short)-(ushort)((short)uVar38 != 0);
            iVar43 = iVar43 + (short)-(ushort)((short)*puVar1 != 0);
            iVar30 = iVar30 + (short)-(ushort)((short)*puVar2 != 0);
          } while (lVar20 != 0);
          uVar41 = uVar41 + iVar42 + iVar43 + iVar30;
          uVar48 = CONCAT26(-(ushort)((short)((ushort)bVar52 << 0xf) < 0),
                            CONCAT24(-(ushort)((short)((ushort)bVar50 << 0xf) < 0),
                                     CONCAT22(-(ushort)((short)((ushort)bVar49 << 0xf) < 0),
                                              -(ushort)((short)(uVar45 << 0xf) < 0)))) &
                   0x8000400020001;
          iVar42 = iVar17;
          if ((short)((short)uVar48 + (short)(uVar48 >> 0x10) + (short)(uVar48 >> 0x20) +
                     (short)(uVar48 >> 0x30)) != 0) {
            iVar42 = 0;
          }
          if (uVar26 == uVar21) goto LAB_010bdc58;
        }
LAB_010bdc28:
        lVar22 = uVar21 - uVar26;
        lVar20 = uVar26 * 0x18 + 0x1c;
        do {
          psVar3 = (short *)((long)puVar18 + lVar20);
          lVar20 = lVar20 + 0x18;
          bVar15 = *psVar3 != 0;
          iVar43 = 0;
          if (!bVar15) {
            iVar43 = iVar42;
          }
          lVar22 = lVar22 + -1;
          uVar41 = uVar41 - bVar15;
          iVar42 = iVar43;
        } while (lVar22 != 0);
      }
LAB_010bdc58:
    }
    local_64 = (undefined1)uVar19;
    local_68 = iVar17;
    if (((*(int *)(param_2 + 8) == 0) || (uVar19 >> 3 == 0)) || (iVar23 < 1)) {
      sqlite3ExprCodeExprList(param_1,puVar18,iVar17,0);
    }
    else {
      iVar42 = 0;
      plVar40[5] = (long)&local_68;
    }
  }
  else if ((int)uVar41 < 1) {
LAB_010bd990:
  }
  else {
    uVar38 = 0;
    do {
      iVar43 = (int)plVar37[0x13];
      if (iVar43 < *(int *)((long)plVar37 + 0x9c)) {
        puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar43 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar43 + 1;
        *puVar24 = 0x5c;
        puVar24[1] = param_3;
        puVar24[2] = uVar38;
        puVar24[3] = iVar17 + uVar38;
        *(undefined8 *)(puVar24 + 4) = 0;
      }
      else {
        growOp3(plVar37,0x5c,param_3,uVar38,iVar17 + uVar38);
      }
      uVar38 = uVar38 + 1;
    } while (uVar41 != uVar38);
  }
  if (cVar39 != '\0') {
    uVar13 = *(undefined1 *)(param_5 + 1);
    uVar16 = codeDistinct(param_1,uVar13,*(undefined4 *)(param_5 + 4),param_7,
                          *(undefined8 *)(param_2 + 0x20),iVar17);
    fixDistinctOpenEph(param_1,uVar13,uVar16,*(undefined4 *)(param_5 + 8));
    if ((plVar40 == (long *)0x0) && (iVar43 = *(int *)(param_2 + 0xc), 0 < iVar43)) {
      iVar30 = (int)plVar37[0x13];
      if (iVar30 < *(int *)((long)plVar37 + 0x9c)) {
        puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar30 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar30 + 1;
        *puVar24 = 0x31;
        puVar24[1] = iVar43;
        *(undefined8 *)(puVar24 + 4) = 0;
        puVar24[2] = param_7;
        puVar24[3] = 1;
      }
      else {
        growOp3(plVar37,0x31,iVar43,param_7,1);
      }
    }
  }
  switch(bVar12) {
  case 1:
    if (*(char *)(param_1 + 0x1f) == '\0') {
      iVar23 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = iVar23;
    }
    else {
      bVar12 = *(char *)(param_1 + 0x1f) - 1;
      *(byte *)(param_1 + 0x1f) = bVar12;
      iVar23 = *(int *)(param_1 + (ulong)bVar12 * 4 + 200);
    }
    iVar42 = (int)plVar37[0x13];
    if (iVar42 < *(int *)((long)plVar37 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar42 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar42 + 1;
      *puVar24 = 0x5f;
      puVar24[1] = iVar17;
      puVar24[2] = uVar41;
      puVar24[3] = iVar23;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      growOp3(plVar37,0x5f,iVar17,uVar41,iVar23);
    }
    iVar42 = (int)plVar37[0x13];
    if (iVar42 < *(int *)((long)plVar37 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar42 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar42 + 1;
      *puVar24 = 0x88;
      puVar24[1] = iVar11;
      puVar24[2] = iVar23;
      puVar24[3] = iVar17;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      iVar42 = growOp3(plVar37,0x88,iVar11,iVar23,iVar17);
    }
    if (*(char *)(*plVar37 + 99) == '\0') {
      lVar20 = plVar37[0x12] + (long)iVar42 * 0x18;
      *(undefined1 *)(lVar20 + 1) = 0xfd;
      *(uint *)(lVar20 + 0x10) = uVar41;
    }
    if (iVar23 != 0) {
      bVar12 = *(byte *)(param_1 + 0x1f);
      if (bVar12 < 8) {
        *(byte *)(param_1 + 0x1f) = bVar12 + 1;
        *(int *)(param_1 + (ulong)bVar12 * 4 + 200) = iVar23;
      }
    }
    break;
  case 2:
    iVar23 = (int)plVar37[0x13];
    if (iVar23 < *(int *)((long)plVar37 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar23 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar23 + 1;
      *puVar24 = 0x8a;
      puVar24[1] = iVar11;
      puVar24[2] = iVar17;
      puVar24[3] = uVar41;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      growOp3(plVar37,0x8a,iVar11,iVar17,uVar41);
    }
    break;
  case 3:
    iVar17 = (int)plVar37[0x13];
    if (iVar17 < *(int *)((long)plVar37 + 0x9c)) {
      puVar27 = (undefined8 *)(plVar37[0x12] + (long)iVar17 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar17 + 1;
      *puVar27 = 0x100000046;
      *(int *)(puVar27 + 1) = iVar11;
      *(undefined4 *)((long)puVar27 + 0xc) = 0;
      puVar27[2] = 0;
    }
    else {
      growOp3(plVar37,0x46,1,iVar11,0);
    }
    break;
  case 5:
  case 8:
  case 0xc:
  case 0xe:
    iVar43 = iVar23 + 1;
    if (iVar23 == 0) {
      if (*(char *)(param_1 + 0x1f) == '\0') {
        iVar30 = *(int *)(param_1 + 0x38) + 1;
        *(int *)(param_1 + 0x38) = iVar30;
      }
      else {
        bVar49 = *(char *)(param_1 + 0x1f) - 1;
        *(byte *)(param_1 + 0x1f) = bVar49;
        iVar30 = *(int *)(param_1 + (ulong)bVar49 * 4 + 200);
      }
    }
    else if (iVar23 < *(int *)(param_1 + 0x28)) {
      iVar30 = *(int *)(param_1 + 0x2c);
      *(int *)(param_1 + 0x28) = *(int *)(param_1 + 0x28) - iVar43;
      *(int *)(param_1 + 0x2c) = iVar30 + iVar43;
    }
    else {
      iVar30 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = *(int *)(param_1 + 0x38) + iVar43;
    }
    iVar44 = (int)plVar37[0x13];
    if (iVar44 < *(int *)((long)plVar37 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar44 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar44 + 1;
      *puVar24 = 0x5f;
      puVar24[1] = iVar17;
      puVar24[2] = uVar41;
      puVar24[3] = iVar30 + iVar23;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      growOp3(plVar37,0x5f,iVar17,uVar41,iVar30 + iVar23);
    }
    if (bVar12 == 5) {
      iVar44 = (int)plVar37[0x13];
      if (iVar44 < *(int *)((long)plVar37 + 0x9c)) {
        puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar44 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar44 + 1;
        *puVar24 = 0x1f;
        puVar24[1] = iVar11 + 1;
        puVar24[2] = iVar44 + 4;
        puVar24[3] = iVar30;
        *(undefined8 *)(puVar24 + 4) = 0;
      }
      else {
        iVar44 = growOp3(plVar37,0x1f,iVar11 + 1,iVar44 + 4,iVar30);
      }
      if (*(char *)(*plVar37 + 99) == '\0') {
        lVar20 = plVar37[0x12] + (long)iVar44 * 0x18;
        *(undefined1 *)(lVar20 + 1) = 0xfd;
        *(undefined4 *)(lVar20 + 0x10) = 0;
      }
      iVar44 = (int)plVar37[0x13];
      if (iVar44 < *(int *)((long)plVar37 + 0x9c)) {
        puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar44 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar44 + 1;
        *puVar24 = 0x88;
        puVar24[1] = iVar11 + 1;
        puVar24[2] = iVar30;
        puVar24[3] = iVar17;
        *(undefined8 *)(puVar24 + 4) = 0;
      }
      else {
        iVar44 = growOp3(plVar37,0x88,iVar11 + 1,iVar30,iVar17);
      }
      if (*(char *)(*plVar37 + 99) != '\0') goto LAB_010be12c;
      lVar20 = plVar37[0x12] + (long)iVar44 * 0x18;
      *(undefined1 *)(lVar20 + 1) = 0xfd;
      *(uint *)(lVar20 + 0x10) = uVar41;
      if (plVar40 != (long *)0x0) goto LAB_010be130;
LAB_010be1ac:
      if (*(char *)(param_1 + 0x1f) == '\0') {
        iVar17 = *(int *)(param_1 + 0x38) + 1;
        *(int *)(param_1 + 0x38) = iVar17;
      }
      else {
        bVar12 = *(char *)(param_1 + 0x1f) - 1;
        *(byte *)(param_1 + 0x1f) = bVar12;
        iVar17 = *(int *)(param_1 + (ulong)bVar12 * 4 + 200);
      }
      iVar42 = (int)plVar37[0x13];
      if (iVar42 < *(int *)((long)plVar37 + 0x9c)) {
        puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar42 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar42 + 1;
        *puVar24 = 0x7d;
        puVar24[1] = iVar11;
        puVar24[2] = iVar17;
        puVar24[3] = 0;
        *(undefined8 *)(puVar24 + 4) = 0;
      }
      else {
        growOp3(plVar37,0x7d,iVar11,iVar17,0);
      }
      iVar42 = (int)plVar37[0x13];
      if (iVar42 < *(int *)((long)plVar37 + 0x9c)) {
        puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar42 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar42 + 1;
        *puVar24 = 0x7e;
        puVar24[1] = iVar11;
        puVar24[2] = iVar30;
        puVar24[3] = iVar17;
        *(undefined8 *)(puVar24 + 4) = 0;
      }
      else {
        growOp3(plVar37,0x7e,iVar11,iVar30,iVar17);
      }
      if (0 < (int)*(uint *)(plVar37 + 0x13)) {
        *(undefined2 *)(plVar37[0x12] + (ulong)*(uint *)(plVar37 + 0x13) * 0x18 + -0x16) = 8;
      }
      if (iVar17 != 0) {
        bVar12 = *(byte *)(param_1 + 0x1f);
        if (bVar12 < 8) {
          *(byte *)(param_1 + 0x1f) = bVar12 + 1;
          *(int *)(param_1 + (ulong)bVar12 * 4 + 200) = iVar17;
        }
      }
    }
    else {
LAB_010be12c:
      if (plVar40 == (long *)0x0) goto LAB_010be1ac;
LAB_010be130:
      pushOntoSorter(param_1,plVar40,param_2,iVar30 + iVar23,iVar42,1);
    }
    if (iVar23 == 0) {
      if (iVar30 != 0) {
        bVar12 = *(byte *)(param_1 + 0x1f);
        if (bVar12 < 8) {
          *(byte *)(param_1 + 0x1f) = bVar12 + 1;
          *(int *)(param_1 + (ulong)bVar12 * 4 + 200) = iVar30;
        }
      }
    }
    else if (*(int *)(param_1 + 0x28) <= iVar23) {
      *(int *)(param_1 + 0x28) = iVar43;
      *(int *)(param_1 + 0x2c) = iVar30;
    }
    break;
  case 6:
  case 7:
    puVar18 = *(uint **)(param_6 + 0x20);
    cVar39 = *(char *)(param_1 + 0x1f);
    uVar38 = *puVar18;
    uVar21 = (ulong)uVar38;
    if (cVar39 == '\0') {
      iVar23 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = iVar23;
      if (uVar38 != 0xffffffff) goto LAB_010bdfbc;
LAB_010bdfa0:
      iVar42 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = iVar42;
LAB_010bdfac:
      iVar43 = 1;
      bVar15 = true;
    }
    else {
      *(byte *)(param_1 + 0x1f) = cVar39 - 1U;
      iVar23 = *(int *)(param_1 + (ulong)(byte)(cVar39 - 1U) * 4 + 200);
      if (uVar38 == 0xffffffff) {
        if (cVar39 == '\x01') goto LAB_010bdfa0;
        *(byte *)(param_1 + 0x1f) = cVar39 - 2U;
        iVar42 = *(int *)(param_1 + (ulong)(byte)(cVar39 - 2U) * 4 + 200);
        goto LAB_010bdfac;
      }
LAB_010bdfbc:
      iVar43 = uVar38 + 2;
      if (*(int *)(param_1 + 0x28) < iVar43) {
        bVar15 = false;
        iVar42 = *(int *)(param_1 + 0x38) + 1;
        *(int *)(param_1 + 0x38) = *(int *)(param_1 + 0x38) + iVar43;
      }
      else {
        iVar42 = *(int *)(param_1 + 0x2c);
        bVar15 = false;
        *(int *)(param_1 + 0x28) = *(int *)(param_1 + 0x28) - iVar43;
        *(int *)(param_1 + 0x2c) = iVar42 + iVar43;
      }
    }
    iVar30 = iVar42 + uVar38;
    if (bVar12 == 6) {
      iVar44 = (int)plVar37[0x13];
      if (iVar44 < *(int *)((long)plVar37 + 0x9c)) {
        puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar44 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar44 + 1;
        *puVar24 = 0x1f;
        puVar24[1] = iVar11 + 1;
        puVar24[2] = 0;
        puVar24[3] = iVar17;
        *(undefined8 *)(puVar24 + 4) = 0;
      }
      else {
        iVar44 = growOp3(plVar37,0x1f,iVar11 + 1,0,iVar17);
      }
      if (*(char *)(*plVar37 + 99) == '\0') {
        lVar20 = plVar37[0x12] + (long)iVar44 * 0x18;
        *(undefined1 *)(lVar20 + 1) = 0xfd;
        *(uint *)(lVar20 + 0x10) = uVar41;
      }
    }
    else {
      iVar44 = 0;
    }
    iVar46 = (int)plVar37[0x13];
    if (iVar46 < *(int *)((long)plVar37 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar46 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar46 + 1;
      *puVar24 = 0x5f;
      puVar24[1] = iVar17;
      puVar24[2] = uVar41;
      puVar24[3] = iVar30 + 1;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      growOp3(plVar37,0x5f,iVar17,uVar41,iVar30 + 1);
    }
    if (bVar12 == 6) {
      iVar46 = (int)plVar37[0x13];
      if (iVar46 < *(int *)((long)plVar37 + 0x9c)) {
        puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar46 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar46 + 1;
        *puVar24 = 0x88;
        puVar24[1] = iVar11 + 1;
        puVar24[2] = iVar30 + 1;
        puVar24[3] = 0;
        *(undefined8 *)(puVar24 + 4) = 0;
      }
      else {
        growOp3(plVar37,0x88,iVar11 + 1,iVar30 + 1,0);
      }
      if (0 < (int)*(uint *)(plVar37 + 0x13)) {
        *(undefined2 *)(plVar37[0x12] + (ulong)*(uint *)(plVar37 + 0x13) * 0x18 + -0x16) = 0x10;
      }
    }
    if (0 < (int)uVar38) {
      puVar18 = puVar18 + 7;
      iVar46 = iVar42;
      do {
        iVar53 = (int)plVar37[0x13];
        iVar51 = iVar17 + -1 + (uint)(ushort)*puVar18;
        if (iVar53 < *(int *)((long)plVar37 + 0x9c)) {
          puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar53 * 0x18);
          *(int *)(plVar37 + 0x13) = iVar53 + 1;
          *puVar24 = 0x4f;
          puVar24[1] = iVar51;
          puVar24[2] = iVar46;
          puVar24[3] = 0;
          *(undefined8 *)(puVar24 + 4) = 0;
        }
        else {
          growOp3(plVar37,0x4f,iVar51,iVar46,0);
        }
        uVar21 = uVar21 - 1;
        iVar46 = iVar46 + 1;
        puVar18 = puVar18 + 6;
      } while (uVar21 != 0);
    }
    iVar17 = (int)plVar37[0x13];
    if (iVar17 < *(int *)((long)plVar37 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar17 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar17 + 1;
      *puVar24 = 0x7c;
      puVar24[1] = iVar11;
      puVar24[2] = iVar30;
      puVar24[3] = 0;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      growOp3(plVar37,0x7c,iVar11,iVar30,0);
    }
    iVar17 = (int)plVar37[0x13];
    if (iVar17 < *(int *)((long)plVar37 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar17 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar17 + 1;
      *puVar24 = 0x5f;
      puVar24[1] = iVar42;
      puVar24[2] = iVar43;
      puVar24[3] = iVar23;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      growOp3(plVar37,0x5f,iVar42,iVar43,iVar23);
    }
    iVar17 = (int)plVar37[0x13];
    if (iVar17 < *(int *)((long)plVar37 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar17 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar17 + 1;
      *puVar24 = 0x88;
      puVar24[1] = iVar11;
      puVar24[2] = iVar23;
      puVar24[3] = iVar42;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      iVar17 = growOp3(plVar37,0x88,iVar11,iVar23,iVar42);
    }
    if (*(char *)(*plVar37 + 99) == '\0') {
      lVar20 = plVar37[0x12] + (long)iVar17 * 0x18;
      *(undefined1 *)(lVar20 + 1) = 0xfd;
      *(int *)(lVar20 + 0x10) = iVar43;
    }
    if (iVar44 != 0) {
      if (*(char *)(*plVar37 + 99) == '\0') {
        iVar11 = (int)plVar37[0x13] + -1;
        if (-1 < iVar44) {
          iVar11 = iVar44;
        }
        puVar28 = (undefined1 *)(plVar37[0x12] + (long)iVar11 * 0x18);
      }
      else {
        puVar28 = &sqlite3VdbeGetOp_dummy;
      }
      *(int *)(puVar28 + 8) = (int)plVar37[0x13];
    }
    if (iVar23 != 0) {
      bVar12 = *(byte *)(param_1 + 0x1f);
      if (bVar12 < 8) {
        *(byte *)(param_1 + 0x1f) = bVar12 + 1;
        *(int *)(param_1 + (ulong)bVar12 * 4 + 200) = iVar23;
      }
    }
    if (bVar15) {
      if (iVar42 != 0) {
        bVar12 = *(byte *)(param_1 + 0x1f);
        if (bVar12 < 8) {
          *(byte *)(param_1 + 0x1f) = bVar12 + 1;
          *(int *)(param_1 + (ulong)bVar12 * 4 + 200) = iVar42;
        }
      }
    }
    else if (*(int *)(param_1 + 0x28) < iVar43) {
      *(int *)(param_1 + 0x28) = iVar43;
      *(int *)(param_1 + 0x2c) = iVar42;
    }
    break;
  case 9:
  case 0xd:
    if (plVar40 != (long *)0x0) {
LAB_010bdf68:
      pushOntoSorter(param_1,plVar40,param_2,iVar17,iVar42,uVar41,iVar23);
      return;
    }
    if (bVar12 == 0xd) {
      iVar11 = (int)plVar37[0x13];
      iVar17 = *(int *)(param_6 + 4);
      if (*(int *)((long)plVar37 + 0x9c) <= iVar11) {
        uVar55 = 0xe;
        uVar41 = 0;
        goto LAB_010be894;
      }
      puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar11 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar11 + 1;
      *puVar24 = 0xe;
      puVar24[1] = iVar17;
      *(undefined8 *)(puVar24 + 2) = 0;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      iVar11 = (int)plVar37[0x13];
      if (iVar11 < *(int *)((long)plVar37 + 0x9c)) {
        puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar11 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar11 + 1;
        *puVar24 = 0x52;
        puVar24[1] = iVar17;
        puVar24[2] = uVar41;
        puVar24[3] = 0;
        *(undefined8 *)(puVar24 + 4) = 0;
      }
      else {
        uVar55 = 0x52;
LAB_010be894:
        growOp3(plVar37,uVar55,iVar17,uVar41,0);
      }
    }
    goto LAB_010be7c8;
  case 10:
    if (plVar40 != (long *)0x0) goto LAB_010bdf68;
    goto LAB_010be7c8;
  case 0xb:
    if (plVar40 != (long *)0x0) goto LAB_010bdf68;
    if (*(char *)(param_1 + 0x1f) == '\0') {
      iVar23 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = iVar23;
    }
    else {
      bVar12 = *(char *)(param_1 + 0x1f) - 1;
      *(byte *)(param_1 + 0x1f) = bVar12;
      iVar23 = *(int *)(param_1 + (ulong)bVar12 * 4 + 200);
    }
    sqlite3VdbeAddOp4(plVar37,0x5f,iVar17,uVar41,iVar23,*(undefined8 *)(param_6 + 0x18),uVar41);
    iVar42 = (int)plVar37[0x13];
    if (iVar42 < *(int *)((long)plVar37 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar42 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar42 + 1;
      *puVar24 = 0x88;
      puVar24[1] = iVar11;
      puVar24[2] = iVar23;
      puVar24[3] = iVar17;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      iVar42 = growOp3(plVar37,0x88,iVar11,iVar23,iVar17);
    }
    if (*(char *)(*plVar37 + 99) == '\0') {
      lVar20 = plVar37[0x12] + (long)iVar42 * 0x18;
      *(undefined1 *)(lVar20 + 1) = 0xfd;
      *(uint *)(lVar20 + 0x10) = uVar41;
    }
    if (iVar23 != 0) {
      bVar12 = *(byte *)(param_1 + 0x1f);
      if (bVar12 < 8) {
        *(byte *)(param_1 + 0x1f) = bVar12 + 1;
        *(int *)(param_1 + (ulong)bVar12 * 4 + 200) = iVar23;
      }
    }
    goto LAB_010be7c8;
  case 0xf:
    if (plVar40 != (long *)0x0) goto LAB_010bdf68;
    iVar23 = *(int *)(param_6 + 8);
    if (*(char *)(param_1 + 0x1f) == '\0') {
      iVar42 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = iVar42;
    }
    else {
      bVar12 = *(char *)(param_1 + 0x1f) - 1;
      *(byte *)(param_1 + 0x1f) = bVar12;
      iVar42 = *(int *)(param_1 + (ulong)bVar12 * 4 + 200);
    }
    iVar43 = (int)plVar37[0x13];
    if (iVar43 < *(int *)((long)plVar37 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar43 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar43 + 1;
      *puVar24 = 0x32;
      puVar24[1] = iVar17;
      puVar24[2] = param_8;
      puVar24[3] = 0;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      growOp3(plVar37,0x32,iVar17,param_8,0);
    }
    iVar30 = (int)plVar37[0x13];
    iVar43 = iVar17 - (iVar23 >> 0x1f);
    iVar44 = uVar41 + (iVar23 >> 0x1f);
    if (iVar30 < *(int *)((long)plVar37 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar30 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar30 + 1;
      *puVar24 = 0x5f;
      puVar24[1] = iVar43;
      puVar24[2] = iVar44;
      puVar24[3] = iVar42;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      growOp3(plVar37,0x5f,iVar43,iVar44,iVar42);
    }
    if (iVar23 < 0) {
      sqlite3VdbeAddOp3(plVar37,0x7e,iVar11,iVar42,iVar17);
    }
    else {
      sqlite3VdbeAddOp4Int(plVar37,0x88,iVar11,iVar42,iVar17,iVar23);
    }
    goto LAB_010be7c8;
  }
  if (plVar40 == (long *)0x0) {
LAB_010be7c8:
    iVar11 = *(int *)(param_2 + 8);
    if (iVar11 != 0) {
      iVar17 = (int)plVar37[0x13];
      if (iVar17 < *(int *)((long)plVar37 + 0x9c)) {
        puVar24 = (undefined4 *)(plVar37[0x12] + (long)iVar17 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar17 + 1;
        *puVar24 = 0x3c;
        puVar24[1] = iVar11;
        puVar24[2] = param_8;
        puVar24[3] = 0;
        *(undefined8 *)(puVar24 + 4) = 0;
      }
      else {
        growOp3(plVar37,0x3c,iVar11,param_8,0);
      }
    }
  }
  return;
}

