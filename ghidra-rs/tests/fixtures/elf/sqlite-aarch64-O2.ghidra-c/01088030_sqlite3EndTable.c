
void sqlite3EndTable(long *param_1,long *param_2,long *param_3,uint param_4,long param_5)

{
  undefined1 *puVar1;
  byte *pbVar2;
  undefined1 *puVar3;
  undefined1 *puVar4;
  byte *pbVar5;
  byte *pbVar6;
  byte *pbVar7;
  byte *pbVar8;
  byte *pbVar9;
  byte *pbVar10;
  byte *pbVar11;
  undefined1 *puVar12;
  undefined1 *puVar13;
  uint uVar14;
  long *plVar15;
  ushort uVar16;
  undefined2 uVar17;
  uint3 uVar18;
  uint3 uVar19;
  uint3 uVar20;
  uint3 uVar21;
  bool bVar22;
  int iVar23;
  int iVar24;
  undefined8 *puVar25;
  usize uVar26;
  char *pcVar27;
  uint uVar28;
  long lVar29;
  short sVar30;
  ulong uVar31;
  int *piVar32;
  byte *pbVar33;
  undefined1 *puVar34;
  long lVar35;
  ulong uVar36;
  ulong uVar37;
  short *psVar38;
  ulong uVar39;
  long lVar40;
  undefined1 *puVar41;
  byte *pbVar42;
  byte *pbVar43;
  byte *pbVar44;
  byte *pbVar45;
  byte *pbVar46;
  byte *pbVar47;
  byte *pbVar48;
  byte *pbVar49;
  byte *pbVar50;
  undefined1 *puVar51;
  byte *pbVar52;
  byte *pbVar53;
  byte *pbVar54;
  byte *pbVar55;
  byte *pbVar56;
  byte *pbVar57;
  undefined8 *puVar58;
  undefined8 uVar59;
  c_char *s;
  long lVar60;
  char *pcVar61;
  ulong uVar62;
  long lVar63;
  long *plVar64;
  int iVar65;
  int iVar66;
  int iVar67;
  int iVar68;
  int iVar69;
  int iVar70;
  int iVar71;
  int iVar72;
  int iVar73;
  int iVar74;
  int iVar75;
  int iVar76;
  int iVar77;
  int iVar78;
  byte bVar79;
  int iVar80;
  int iVar81;
  int iVar82;
  int iVar83;
  int iVar84;
  int iVar85;
  int iVar86;
  int iVar87;
  int iVar88;
  int iVar89;
  int iVar90;
  int iVar91;
  int iVar92;
  int iVar93;
  int iVar94;
  int iVar95;
  undefined1 uVar96;
  long *local_128;
  undefined8 *puStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  ulong uStack_100;
  undefined8 local_f8;
  undefined8 local_f0;
  undefined8 uStack_e8;
  ulong local_e0;
  undefined8 uStack_d8;
  undefined8 uStack_d0;
  undefined8 *local_c8;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 uStack_98;
  undefined8 uStack_90;
  undefined8 uStack_88;
  undefined8 local_80;
  
  if (param_3 == (long *)0x0 && param_5 == 0) {
    return;
  }
  puVar58 = (undefined8 *)param_1[0x27];
  if (puVar58 == (undefined8 *)0x0) {
    return;
  }
  lVar63 = *param_1;
  if (param_5 == 0) {
    pcVar61 = (char *)*puVar58;
    pcVar27 = strrchr(pcVar61,0x5f);
    if (pcVar27 != (char *)0x0) {
      *pcVar27 = '\0';
      lVar35 = sqlite3FindTable(lVar63,pcVar61,0);
      *pcVar27 = '_';
      if (((lVar35 != 0) && (*(char *)(lVar35 + 0x3f) == '\x01')) &&
         (iVar24 = sqlite3IsShadowTableOf(lVar63,lVar35,pcVar61), iVar24 != 0)) {
        *(uint *)(puVar58 + 6) = *(uint *)(puVar58 + 6) | 0x1000;
      }
    }
    if (*(char *)(lVar63 + 0xc5) != '\0') {
      iVar24 = *(int *)(lVar63 + 0xc0);
      if (*(char *)((long)puVar58 + 0x3f) == '\0') {
        *(int *)(puVar58 + 5) = iVar24;
        if (iVar24 == 1) {
          *(uint *)(puVar58 + 6) = *(uint *)(puVar58 + 6) | 1;
        }
      }
      else {
        if (iVar24 != 0) goto LAB_01088074;
        *(undefined4 *)(puVar58 + 5) = 0;
      }
    }
  }
  else if (*(char *)(lVar63 + 0xc5) != '\0') {
LAB_01088074:
    pcVar27 = "";
    goto LAB_0108807c;
  }
  if ((param_4 >> 0x10 & 1) != 0) {
    sVar30 = *(short *)((long)puVar58 + 0x36);
    *(uint *)(puVar58 + 6) = *(uint *)(puVar58 + 6) | 0x10000;
    if (0 < sVar30) {
      lVar29 = 0;
      lVar35 = 0;
      do {
        lVar40 = puVar58[1];
        lVar60 = lVar40 + lVar29;
        bVar79 = *(byte *)(lVar60 + 8);
        if (bVar79 >> 4 == 1) {
          *(undefined1 *)(lVar60 + 9) = 0x41;
        }
        else if (bVar79 >> 4 == 0) {
          uVar59 = *puVar58;
          s = *(c_char **)(lVar40 + lVar29);
          if ((*(ushort *)(lVar40 + lVar29 + 0xe) >> 2 & 1) == 0) {
            sqlite3ErrorMsg(param_1,"missing datatype for %s.%s",uVar59,s);
            return;
          }
          uVar26 = strlen(s);
          sqlite3ErrorMsg(param_1,"unknown datatype for %s.%s: \"%s\"",uVar59,s,s + uVar26 + 1);
          return;
        }
        if ((((*(ushort *)(lVar40 + lVar29 + 0xe) & 1) != 0) && ((bVar79 & 0xf) == 0)) &&
           (lVar35 != *(short *)((long)puVar58 + 0x34))) {
          *(byte *)(lVar60 + 8) = bVar79 | 2;
          sVar30 = *(short *)((long)puVar58 + 0x36);
          *(uint *)(puVar58 + 6) = *(uint *)(puVar58 + 6) | 0x800;
        }
        lVar35 = lVar35 + 1;
        lVar29 = lVar29 + 0x10;
      } while (lVar35 < sVar30);
    }
  }
  if ((param_4 >> 7 & 1) != 0) {
    uVar28 = *(uint *)(puVar58 + 6);
    if ((uVar28 >> 3 & 1) != 0) {
      pcVar27 = "AUTOINCREMENT not allowed on WITHOUT ROWID tables";
LAB_0108807c:
      sqlite3ErrorMsg(param_1,pcVar27);
      return;
    }
    if ((uVar28 >> 2 & 1) == 0) {
      sqlite3ErrorMsg(param_1,"PRIMARY KEY missing on table %s",*puVar58);
      return;
    }
    *(uint *)(puVar58 + 6) = uVar28 | 0x280;
    convertToWithoutRowidTable(param_1,puVar58);
  }
  if (puVar58[0xc] == 0) {
    uVar62 = 0xffff8000;
  }
  else {
    uVar62 = 0xffffffff;
    plVar64 = (long *)(*(long *)(lVar63 + 0x20) + 0x18);
    do {
      lVar35 = *plVar64;
      uVar62 = (ulong)((int)uVar62 + 1);
      plVar64 = plVar64 + 4;
    } while (lVar35 != puVar58[0xc]);
  }
  if (puVar58[4] != 0) {
    local_f8 = 0;
    local_80 = 0;
    uStack_98 = 0;
    local_a0 = 0;
    uStack_88 = 0;
    uStack_90 = 0;
    local_108 = 0;
    uStack_110 = 0;
    local_118 = 0;
    local_e0 = 0;
    uStack_d0 = 0;
    uStack_b8 = 0;
    local_c0 = 0;
    uStack_b0 = 0;
    uStack_e8 = 0;
    local_f0 = 1;
    uStack_d8 = *puVar58;
    local_a8 = 0xffffffff;
    puStack_120 = &local_f0;
    uVar28 = 0x10004;
    if (puVar58[0xc] != *(long *)(*(long *)(*param_1 + 0x20) + 0x38)) {
      uVar28 = 0x50004;
    }
    uStack_100 = (ulong)uVar28;
    local_128 = param_1;
    local_c8 = puVar58;
    sqlite3ResolveExprListNames(&local_128);
    if ((int)param_1[6] != 0) {
      if (puVar58[4] != 0) {
        exprListDeleteNN(lVar63);
      }
      puVar58[4] = 0;
    }
  }
  uVar31 = (ulong)*(short *)((long)puVar58 + 0x36);
  if ((*(byte *)(puVar58 + 6) & 0x60) != 0) {
    if (*(short *)((long)puVar58 + 0x36) < 1) {
LAB_0108850c:
      sqlite3ErrorMsg(param_1,"must have at least one non-generated column");
      return;
    }
    lVar29 = 0;
    lVar35 = 0;
    iVar24 = 0;
    do {
      if ((*(ushort *)(puVar58[1] + lVar29 + 0xe) & 0x60) == 0) {
        iVar24 = iVar24 + 1;
      }
      else {
        uVar16 = *(ushort *)(puVar58[1] + lVar29 + 0xc);
        if (((uVar16 == 0) || (*(char *)((long)puVar58 + 0x3f) != '\0')) ||
           ((piVar32 = (int *)puVar58[10], piVar32 == (int *)0x0 || (*piVar32 < (int)(uint)uVar16)))
           ) {
          uVar59 = 0;
        }
        else {
          uVar59 = *(undefined8 *)(piVar32 + (ulong)uVar16 * 6 + -4);
        }
        local_f8 = 0;
        local_80 = 0;
        uStack_110 = 0;
        local_118 = 0;
        local_108 = 0;
        uStack_98 = 0;
        local_a0 = 0;
        uStack_88 = 0;
        uStack_90 = 0;
        local_e0 = 0;
        uStack_d0 = 0;
        uStack_b8 = 0;
        local_c0 = 0;
        uStack_b0 = 0;
        uStack_e8 = 0;
        local_f0 = 1;
        uStack_d8 = *puVar58;
        local_a8 = 0xffffffff;
        puStack_120 = &local_f0;
        uVar28 = 0x10008;
        if (puVar58[0xc] != *(long *)(*(long *)(*param_1 + 0x20) + 0x38)) {
          uVar28 = 0x50008;
        }
        uStack_100 = (ulong)uVar28;
        local_128 = param_1;
        local_c8 = puVar58;
        iVar23 = sqlite3ResolveExprNames(&local_128,uVar59);
        if (iVar23 != 0) {
          lVar60 = puVar58[1];
          puVar25 = (undefined8 *)sqlite3DbMallocRawNN(lVar63,0x48);
          if (puVar25 != (undefined8 *)0x0) {
            puVar25[8] = 0;
            puVar25[1] = 0;
            *puVar25 = 0;
            puVar25[3] = 0;
            puVar25[2] = 0;
            *(undefined1 *)puVar25 = 0x78;
            puVar25[5] = 0;
            puVar25[4] = 0;
            puVar25[7] = 0;
            puVar25[6] = 0;
            *(undefined2 *)((long)puVar25 + 0x32) = 0xffff;
            *(undefined4 *)(puVar25 + 5) = 1;
          }
          sqlite3ColumnSetExpr(param_1,puVar58,lVar60 + lVar29);
        }
      }
      lVar35 = lVar35 + 1;
      lVar29 = lVar29 + 0x10;
    } while (lVar35 < (short)*(ushort *)((long)puVar58 + 0x36));
    if (iVar24 == 0) goto LAB_0108850c;
    uVar31 = (ulong)*(ushort *)((long)puVar58 + 0x36);
  }
  if ((short)uVar31 < 1) {
    iVar24 = 0;
  }
  else {
    uVar28 = (uint)uVar31 & 0xffff;
    lVar35 = puVar58[1];
    if (uVar28 < 0x10) {
      iVar24 = 0;
    }
    else {
      uVar36 = uVar31 & 0xffff;
      if (uVar28 < 0x20) {
        uVar37 = 0;
        iVar24 = 0;
      }
      else {
        iVar24 = 0;
        iVar23 = 0;
        iVar65 = 0;
        iVar66 = 0;
        iVar67 = 0;
        iVar68 = 0;
        iVar69 = 0;
        iVar70 = 0;
        uVar37 = uVar31 & 0x7fe0;
        iVar75 = 0;
        iVar76 = 0;
        iVar77 = 0;
        iVar78 = 0;
        iVar71 = 0;
        iVar72 = 0;
        iVar73 = 0;
        iVar74 = 0;
        puVar34 = (undefined1 *)(lVar35 + 0x10a);
        iVar80 = 0;
        iVar81 = 0;
        iVar82 = 0;
        iVar83 = 0;
        iVar84 = 0;
        iVar85 = 0;
        iVar86 = 0;
        iVar87 = 0;
        uVar39 = uVar31 & 0x7fe0;
        iVar88 = 0;
        iVar89 = 0;
        iVar90 = 0;
        iVar91 = 0;
        iVar92 = 0;
        iVar93 = 0;
        iVar94 = 0;
        iVar95 = 0;
        do {
          puVar3 = puVar34 + -0x100;
          puVar41 = puVar34 + -0xf0;
          puVar4 = puVar34 + -0x80;
          puVar1 = puVar34 + 0x80;
          uVar96 = *puVar34;
          puVar51 = puVar34 + -0x70;
          puVar12 = puVar34 + 0x90;
          puVar13 = puVar34 + 0x10;
          pbVar48 = puVar34 + -0xe0;
          pbVar52 = puVar34 + -0x60;
          pbVar33 = puVar34 + 0xa0;
          pbVar2 = puVar34 + 0x20;
          uVar39 = uVar39 - 0x20;
          pbVar45 = puVar34 + -0xd0;
          pbVar53 = puVar34 + -0x50;
          pbVar5 = puVar34 + 0xb0;
          pbVar6 = puVar34 + 0x30;
          pbVar49 = puVar34 + -0xc0;
          pbVar54 = puVar34 + -0x40;
          pbVar7 = puVar34 + 0xc0;
          pbVar8 = puVar34 + 0x40;
          pbVar46 = puVar34 + -0xb0;
          pbVar55 = puVar34 + -0x30;
          pbVar9 = puVar34 + 0xd0;
          pbVar10 = puVar34 + 0x50;
          pbVar50 = puVar34 + -0xa0;
          pbVar56 = puVar34 + -0x20;
          pbVar11 = puVar34 + 0xe0;
          pbVar42 = puVar34 + 0x60;
          pbVar47 = puVar34 + -0x90;
          pbVar57 = puVar34 + -0x10;
          pbVar43 = puVar34 + 0xf0;
          pbVar44 = puVar34 + 0x70;
          puVar34 = puVar34 + 0x200;
          uVar18 = CONCAT12(*pbVar48,CONCAT11(*puVar41,*puVar3));
          uVar19 = CONCAT12(*pbVar52,CONCAT11(*puVar51,*puVar4));
          uVar21 = CONCAT12(*pbVar33,CONCAT11(*puVar12,*puVar1));
          uVar20 = CONCAT12(*pbVar2,CONCAT11(*puVar13,uVar96));
          iVar75 = iVar75 + (CONCAT12(*pbVar46,(ushort)*pbVar49) & 0xffff);
          iVar76 = iVar76 + (uint)*pbVar46;
          iVar77 = iVar77 + (uint)*pbVar50;
          iVar78 = iVar78 + (uint)*pbVar47;
          iVar67 = iVar67 + (uVar18 & 0xff);
          iVar68 = iVar68 + ((uVar18 & 0xff00) >> 8);
          iVar69 = iVar69 + (uint)*pbVar48;
          iVar70 = iVar70 + (uint)*pbVar45;
          iVar80 = iVar80 + (CONCAT12(*pbVar55,(ushort)*pbVar54) & 0xffff);
          iVar81 = iVar81 + (uint)*pbVar55;
          iVar82 = iVar82 + (uint)*pbVar56;
          iVar83 = iVar83 + (uint)*pbVar57;
          iVar71 = iVar71 + (uVar19 & 0xff);
          iVar72 = iVar72 + ((uVar19 & 0xff00) >> 8);
          iVar73 = iVar73 + (uint)*pbVar52;
          iVar74 = iVar74 + (uint)*pbVar53;
          iVar92 = iVar92 + (CONCAT12(*pbVar9,(ushort)*pbVar7) & 0xffff);
          iVar93 = iVar93 + (uint)*pbVar9;
          iVar94 = iVar94 + (uint)*pbVar11;
          iVar95 = iVar95 + (uint)*pbVar43;
          iVar24 = iVar24 + (CONCAT12(*pbVar10,(ushort)*pbVar8) & 0xffff);
          iVar23 = iVar23 + (uint)*pbVar10;
          iVar65 = iVar65 + (uint)*pbVar42;
          iVar66 = iVar66 + (uint)*pbVar44;
          iVar88 = iVar88 + (uVar21 & 0xff);
          iVar89 = iVar89 + ((uVar21 & 0xff00) >> 8);
          iVar90 = iVar90 + (uint)*pbVar33;
          iVar91 = iVar91 + (uint)*pbVar5;
          iVar84 = iVar84 + (uVar20 & 0xff);
          iVar85 = iVar85 + ((uVar20 & 0xff00) >> 8);
          iVar86 = iVar86 + (uint)*pbVar2;
          iVar87 = iVar87 + (uint)*pbVar6;
        } while (uVar39 != 0);
        iVar24 = iVar84 + iVar67 + iVar88 + iVar71 + iVar24 + iVar75 + iVar92 + iVar80 +
                 iVar85 + iVar68 + iVar89 + iVar72 + iVar23 + iVar76 + iVar93 + iVar81 +
                 iVar86 + iVar69 + iVar90 + iVar73 + iVar65 + iVar77 + iVar94 + iVar82 +
                 iVar87 + iVar70 + iVar91 + iVar74 + iVar66 + iVar78 + iVar95 + iVar83;
        if (uVar37 == uVar36) goto LAB_01088878;
        if (((uint)uVar36 >> 4 & 1) == 0) {
          lVar35 = lVar35 + uVar37 * 0x10;
          uVar28 = uVar28 - (int)uVar37;
          goto LAB_0108885c;
        }
      }
      iVar65 = 0;
      iVar66 = 0;
      iVar67 = 0;
      iVar68 = 0;
      iVar69 = 0;
      iVar70 = 0;
      iVar71 = 0;
      iVar72 = 0;
      iVar73 = 0;
      iVar74 = 0;
      iVar75 = 0;
      iVar76 = 0;
      iVar77 = 0;
      iVar78 = 0;
      pbVar33 = (byte *)(lVar35 + uVar37 * 0x10 + 0x8a);
      iVar23 = 0;
      uVar31 = uVar31 & 0x7ff0;
      lVar35 = lVar35 + uVar31 * 0x10;
      uVar28 = uVar28 - (int)uVar31;
      lVar29 = uVar37 - uVar31;
      do {
        bVar79 = *pbVar33;
        pbVar2 = pbVar33 + -0x80;
        pbVar5 = pbVar33 + 0x10;
        pbVar42 = pbVar33 + -0x70;
        lVar29 = lVar29 + 0x10;
        pbVar6 = pbVar33 + 0x20;
        pbVar43 = pbVar33 + -0x60;
        pbVar7 = pbVar33 + 0x30;
        pbVar44 = pbVar33 + -0x50;
        pbVar8 = pbVar33 + 0x40;
        pbVar45 = pbVar33 + -0x40;
        pbVar9 = pbVar33 + 0x50;
        pbVar46 = pbVar33 + -0x30;
        pbVar10 = pbVar33 + 0x60;
        pbVar47 = pbVar33 + -0x20;
        pbVar11 = pbVar33 + 0x70;
        pbVar48 = pbVar33 + -0x10;
        pbVar33 = pbVar33 + 0x100;
        iVar75 = iVar75 + (CONCAT12(*pbVar9,(ushort)*pbVar8) & 0xffff);
        iVar76 = iVar76 + (uint)*pbVar9;
        iVar77 = iVar77 + (uint)*pbVar10;
        iVar78 = iVar78 + (uint)*pbVar11;
        iVar71 = iVar71 + (CONCAT12(*pbVar46,(ushort)*pbVar45) & 0xffff);
        iVar72 = iVar72 + (uint)*pbVar46;
        iVar73 = iVar73 + (uint)*pbVar47;
        iVar74 = iVar74 + (uint)*pbVar48;
        iVar67 = iVar67 + (CONCAT12(*pbVar5,(ushort)bVar79) & 0xffff);
        iVar68 = iVar68 + (uint)*pbVar5;
        iVar69 = iVar69 + (uint)*pbVar6;
        iVar70 = iVar70 + (uint)*pbVar7;
        iVar24 = iVar24 + (CONCAT12(*pbVar42,(ushort)*pbVar2) & 0xffff);
        iVar23 = iVar23 + (uint)*pbVar42;
        iVar65 = iVar65 + (uint)*pbVar43;
        iVar66 = iVar66 + (uint)*pbVar44;
      } while (lVar29 != 0);
      iVar24 = iVar24 + iVar67 + iVar71 + iVar75 + iVar23 + iVar68 + iVar72 + iVar76 +
               iVar65 + iVar69 + iVar73 + iVar77 + iVar66 + iVar70 + iVar74 + iVar78;
      if (uVar31 == uVar36) goto LAB_01088878;
    }
LAB_0108885c:
    uVar28 = uVar28 + 1;
    pbVar33 = (byte *)(lVar35 + 10);
    do {
      uVar28 = uVar28 - 1;
      iVar24 = iVar24 + (uint)*pbVar33;
      pbVar33 = pbVar33 + 0x10;
    } while (1 < uVar28);
  }
LAB_01088878:
  uVar28 = (iVar24 + (uint)(*(ushort *)((long)puVar58 + 0x34) >> 0xf)) * 4;
  uVar31 = (ulong)uVar28;
  if (uVar28 < 8) {
    if (uVar28 != 0) {
      uVar31 = 0;
      sVar30 = 0x1e;
      goto LAB_010888d8;
    }
    sVar30 = 0;
  }
  else {
    sVar30 = 0x28;
    uVar36 = uVar31;
    if (0xff < uVar28) {
      do {
        uVar31 = uVar36 >> 4;
        sVar30 = sVar30 + 0x28;
        bVar22 = 0xfff < uVar36;
        uVar36 = uVar31;
      } while (bVar22);
    }
    uVar36 = uVar31;
    if (0xf < uVar31) {
      do {
        uVar31 = uVar36 >> 1;
        sVar30 = sVar30 + 10;
        bVar22 = 0x1f < uVar36;
        uVar36 = uVar31;
      } while (bVar22);
    }
LAB_010888d8:
    sVar30 = sVar30 + *(short *)("0123456789:;<=>?`abcdefghijklmno" + (uVar31 & 7) * 2 + 0x20) + -10
    ;
  }
  lVar35 = puVar58[2];
  *(short *)((long)puVar58 + 0x3c) = sVar30;
  for (; lVar35 != 0; lVar35 = *(long *)(lVar35 + 0x28)) {
    uVar31 = (ulong)*(ushort *)(lVar35 + 0x60);
    uVar36 = 0;
    if (uVar31 != 0) {
      iVar24 = 0;
      psVar38 = *(short **)(lVar35 + 8);
      do {
        if ((long)*psVar38 < 0) {
          uVar28 = 1;
        }
        else {
          uVar28 = (uint)*(byte *)(*(long *)(*(long *)(lVar35 + 0x18) + 8) + (long)*psVar38 * 0x10 +
                                  10);
        }
        uVar31 = uVar31 - 1;
        iVar24 = uVar28 + iVar24;
        psVar38 = psVar38 + 1;
      } while (uVar31 != 0);
      uVar28 = iVar24 * 4;
      uVar36 = (ulong)uVar28;
      if (uVar28 < 8) {
        if (uVar28 == 0) goto LAB_01088988;
        uVar36 = 0;
        iVar24 = 0x1e;
      }
      else {
        iVar24 = 0x28;
        uVar31 = uVar36;
        if (0xff < uVar28) {
          do {
            uVar36 = uVar31 >> 4;
            iVar24 = iVar24 + 0x28;
            bVar22 = 0xfff < uVar31;
            uVar31 = uVar36;
          } while (bVar22);
        }
        uVar31 = uVar36;
        if (0xf < uVar36) {
          do {
            uVar36 = uVar31 >> 1;
            iVar24 = iVar24 + 10;
            bVar22 = 0x1f < uVar31;
            uVar31 = uVar36;
          } while (bVar22);
        }
      }
      uVar36 = (ulong)((iVar24 + (uint)*(ushort *)
                                        ("0123456789:;<=>?`abcdefghijklmno" +
                                        (uVar36 & 7) * 2 + 0x20)) - 10);
    }
LAB_01088988:
    *(short *)(lVar35 + 0x5c) = (short)uVar36;
  }
  if (*(char *)(lVar63 + 0xc5) == '\0') {
    plVar64 = (long *)param_1[2];
    if (plVar64 == (long *)0x0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
        *(undefined1 *)((long)param_1 + 0x23) = 1;
      }
      plVar64 = (long *)sqlite3VdbeCreate(param_1);
      if (plVar64 == (long *)0x0) {
        return;
      }
    }
    sqlite3VdbeAddOp1(plVar64,0x78,0);
    bVar22 = *(char *)((long)puVar58 + 0x3f) != '\0';
    pcVar27 = "TABLE";
    if (bVar22) {
      pcVar27 = "VIEW";
    }
    pcVar61 = "table";
    if (bVar22) {
      pcVar61 = "view";
    }
    if (param_5 == 0) {
      plVar15 = param_3;
      if (param_4 != 0) {
        plVar15 = param_1 + 0x1f;
      }
      iVar24 = (int)(char *)*plVar15 - (int)param_1[0x1d];
      if (*(char *)*plVar15 != ';') {
        iVar24 = (int)plVar15[1] + iVar24;
      }
      uVar59 = sqlite3MPrintf(lVar63,"CREATE %s %.*s",pcVar27,iVar24);
    }
    else {
      iVar24 = (int)param_1[7];
      plVar15 = param_1;
      if ((long *)param_1[0x14] != (long *)0x0) {
        plVar15 = (long *)param_1[0x14];
      }
      *(int *)(param_1 + 7) = iVar24 + 3;
      *(undefined1 *)((long)plVar15 + 0x21) = 1;
      sqlite3VdbeAddOp3(plVar64,0x65,1,*(undefined4 *)((long)param_1 + 0x7c),uVar62);
      uVar28 = *(uint *)(plVar64 + 0x13);
      if (0 < (int)uVar28) {
        *(undefined2 *)(plVar64[0x12] + (ulong)uVar28 * 0x18 + -0x16) = 0x10;
      }
      *(undefined4 *)((long)param_1 + 0x34) = 2;
      sqlite3VdbeAddOp3(plVar64,0xd,iVar24 + 1,0,uVar28 + 1);
      if ((int)param_1[6] != 0) {
        return;
      }
      lVar35 = sqlite3ResultSetOfSelect(param_1,param_5,0x41);
      if (lVar35 == 0) {
        return;
      }
      uVar17 = *(undefined2 *)(lVar35 + 0x36);
      *(undefined2 *)(puVar58 + 7) = uVar17;
      *(undefined2 *)((long)puVar58 + 0x36) = uVar17;
      puVar58[1] = *(undefined8 *)(lVar35 + 8);
      *(undefined2 *)(lVar35 + 0x36) = 0;
      *(undefined8 *)(lVar35 + 8) = 0;
      sqlite3DeleteTable(lVar63,lVar35);
      local_f0 = CONCAT71(local_f0._1_7_,0xd);
      uStack_d8 = 0;
      local_f0 = CONCAT44(iVar24 + 1,(undefined4)local_f0);
      uStack_e8 = 0;
      local_e0 = local_e0 & 0xffffffff00000000;
      sqlite3Select(param_1,param_5,&local_f0);
      if ((int)param_1[6] != 0) {
        return;
      }
      sqlite3VdbeEndCoroutine(plVar64,iVar24 + 1);
      if (*(char *)(*plVar64 + 99) == '\0') {
        uVar14 = (int)plVar64[0x13] - 1;
        if (-1 < (int)uVar28) {
          uVar14 = uVar28;
        }
        puVar34 = (undefined1 *)(plVar64[0x12] + (long)(int)uVar14 * 0x18);
      }
      else {
        puVar34 = &sqlite3VdbeGetOp_dummy;
      }
      *(int *)(puVar34 + 8) = (int)plVar64[0x13];
      iVar23 = sqlite3VdbeAddOp1(plVar64,0xe,local_f0._4_4_);
      sqlite3VdbeAddOp3(plVar64,0x5f,uStack_e8._4_4_,local_e0 & 0xffffffff,iVar24 + 2);
      sqlite3TableAffinity(plVar64,puVar58,0);
      sqlite3VdbeAddOp2(plVar64,0x7d,1,iVar24 + 3);
      sqlite3VdbeAddOp3(plVar64,0x7e,1,iVar24 + 2,iVar24 + 3);
      sqlite3VdbeGoto(plVar64,iVar23);
      if (*(char *)(*plVar64 + 99) == '\0') {
        iVar24 = (int)plVar64[0x13] + -1;
        if (-1 < iVar23) {
          iVar24 = iVar23;
        }
        puVar34 = (undefined1 *)(plVar64[0x12] + (long)iVar24 * 0x18);
      }
      else {
        puVar34 = &sqlite3VdbeGetOp_dummy;
      }
      *(int *)(puVar34 + 8) = (int)plVar64[0x13];
      sqlite3VdbeAddOp1(plVar64,0x78,1);
      uVar59 = createTableStmt(lVar63,puVar58);
    }
    sqlite3NestedParse(param_1,
                       "UPDATE %Q.sqlite_master SET type=\'%s\', name=%Q, tbl_name=%Q, rootpage=#%d, sql=%Q WHERE rowid=#%d"
                       ,*(undefined8 *)
                         (*(long *)(lVar63 + 0x20) +
                         (-(uVar62 >> 0x1f) & 0xffffffe000000000 | uVar62 << 5)),pcVar61,*puVar58,
                       *puVar58,*(undefined4 *)((long)param_1 + 0x7c),uVar59,(int)param_1[0xf]);
    sqlite3DbFree(lVar63,uVar59);
    sqlite3ChangeCookie(param_1,uVar62);
    if ((((*(byte *)(puVar58 + 6) >> 3 & 1) != 0) && (*(char *)((long)param_1 + 0x10c) == '\0')) &&
       (puVar25 = (undefined8 *)(*(long *)(lVar63 + 0x20) + (long)(int)uVar62 * 0x20),
       *(long *)(puVar25[3] + 0x68) == 0)) {
      sqlite3NestedParse(param_1,"CREATE TABLE %Q.sqlite_sequence(name,seq)",*puVar25);
    }
    uVar59 = sqlite3MPrintf(lVar63,"tbl_name=\'%q\' AND type!=\'trigger\'",*puVar58);
    sqlite3VdbeAddParseSchemaOp(plVar64,uVar62,uVar59,0);
    if (*(char *)(lVar63 + 0xc5) == '\0') goto joined_r0x01088dc0;
  }
  lVar35 = sqlite3HashInsert(puVar58[0xc] + 8,*puVar58,puVar58);
  if (lVar35 != 0) {
    if (*(char *)(lVar63 + 99) != '\0') {
      return;
    }
    if (*(char *)(lVar63 + 100) != '\0') {
      return;
    }
    *(undefined1 *)(lVar63 + 99) = 1;
    if (0 < *(int *)(lVar63 + 0xdc)) {
      *(undefined4 *)(lVar63 + 400) = 1;
    }
    *(undefined2 *)(lVar63 + 0x19c) = 0;
    *(int *)(lVar63 + 0x198) = *(int *)(lVar63 + 0x198) + 1;
    if (*(long *)(lVar63 + 0x158) == 0) {
      return;
    }
    *(undefined4 *)(*(long *)(lVar63 + 0x158) + 0x18) = 7;
    return;
  }
  param_1[0x27] = 0;
  *(uint *)(lVar63 + 0x2c) = *(uint *)(lVar63 + 0x2c) | 1;
  iVar24 = strcmp((char *)*puVar58,"sqlite_sequence");
  if (iVar24 == 0) {
    *(undefined8 **)(puVar58[0xc] + 0x68) = puVar58;
  }
joined_r0x01088dc0:
  if ((param_5 == 0) && (*(char *)((long)puVar58 + 0x3f) == '\0')) {
    if (*param_2 != 0) {
      param_3 = param_2;
    }
    *(int *)(puVar58 + 8) = ((int)*param_3 - (int)param_1[0x1d]) + 0xd;
  }
  return;
}

