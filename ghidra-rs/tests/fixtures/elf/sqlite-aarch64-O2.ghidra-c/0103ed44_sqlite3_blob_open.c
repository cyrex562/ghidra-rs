
undefined8
sqlite3_blob_open(long param_1,undefined8 param_2,undefined8 param_3,byte *param_4,
                 undefined8 param_5,int param_6,undefined8 *param_7)

{
  undefined4 uVar1;
  undefined4 uVar2;
  byte bVar3;
  char cVar4;
  short sVar5;
  int iVar6;
  int iVar7;
  undefined8 *puVar8;
  undefined8 *puVar9;
  long *plVar10;
  undefined8 uVar11;
  char *pcVar12;
  byte *pbVar13;
  uint uVar14;
  uint uVar15;
  ulong uVar16;
  long lVar17;
  undefined4 *puVar18;
  long lVar19;
  undefined8 *puVar20;
  long lVar21;
  byte *pbVar22;
  int *piVar23;
  undefined4 *puVar24;
  short *psVar25;
  long lVar26;
  undefined1 *puVar27;
  uint uVar28;
  uint uVar29;
  long local_220;
  undefined8 *puStack_218;
  undefined8 uStack_210;
  undefined8 uStack_208;
  undefined8 uStack_200;
  undefined8 local_1f8;
  undefined4 uStack_1f0;
  undefined4 uStack_1ec;
  undefined4 uStack_1e8;
  undefined4 uStack_1e4;
  undefined8 uStack_1e0;
  undefined8 local_1d8;
  undefined8 uStack_1d0;
  undefined8 local_1c8;
  undefined8 uStack_1c0;
  undefined8 local_1b8;
  undefined8 uStack_1b0;
  undefined8 local_1a8;
  undefined8 uStack_1a0;
  undefined8 local_198;
  undefined8 uStack_190;
  undefined8 local_188;
  undefined8 uStack_180;
  undefined8 local_178;
  undefined8 uStack_170;
  undefined8 local_168;
  undefined8 uStack_160;
  undefined8 local_158;
  undefined8 uStack_150;
  undefined8 local_148;
  undefined8 uStack_140;
  undefined8 local_138;
  undefined8 uStack_130;
  undefined8 local_128;
  undefined8 uStack_120;
  ulong local_118;
  undefined8 uStack_110;
  undefined8 uStack_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined8 uStack_e8;
  undefined8 uStack_e0;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined8 uStack_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined8 uStack_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  undefined8 *local_88 [3];
  
  local_88[0] = (undefined8 *)0x0;
  *param_7 = 0;
  uVar14 = (uint)(param_6 != 0);
  if (param_1 == 0) {
    puVar8 = (undefined8 *)sqlite3Malloc(0x38);
    if (puVar8 != (undefined8 *)0x0) goto LAB_0103eda8;
LAB_0103f3b4:
    uStack_208 = 0;
    uStack_210 = 0;
    local_1f8 = 0;
    uStack_200 = 0;
    uStack_1e8 = 0;
    uStack_1e4 = 0;
    uStack_1f0 = 0;
    uStack_1ec = 0;
    local_1d8 = 0;
    uStack_1e0 = 0;
    local_1c8 = 0;
    uStack_1d0 = 0;
    local_1b8 = 0;
    uStack_1c0 = 0;
    local_1a8 = 0;
    uStack_1b0 = 0;
    local_198 = 0;
    uStack_1a0 = 0;
    local_188 = 0;
    uStack_190 = 0;
    local_178 = 0;
    uStack_180 = 0;
    local_168 = 0;
    uStack_170 = 0;
    local_158 = 0;
    uStack_160 = 0;
    local_148 = 0;
    uStack_150 = 0;
    local_138 = 0;
    uStack_140 = 0;
    local_128 = 0;
    uStack_130 = 0;
    local_118 = 0;
    uStack_120 = 0;
    uStack_108 = 0;
    uStack_110 = 0;
    local_f8 = 0;
    uStack_100 = 0;
    uStack_e8 = 0;
    uStack_f0 = 0;
    local_d8 = 0;
    uStack_e0 = 0;
    uStack_c8 = 0;
    uStack_d0 = 0;
    local_b8 = 0;
    uStack_c0 = 0;
    uStack_a8 = 0;
    uStack_b0 = 0;
    local_98 = 0;
    uStack_a0 = 0;
    puStack_218 = (undefined8 *)0x0;
    local_220 = 0;
LAB_0103f3ec:
    if (*(char *)(param_1 + 99) == '\0') {
      iVar7 = 0;
      *param_7 = puVar8;
    }
    else {
      iVar7 = 0;
LAB_0103f498:
      if (puVar8 != (undefined8 *)0x0) goto LAB_0103f49c;
    }
  }
  else {
    puVar8 = (undefined8 *)sqlite3DbMallocRawNN(param_1,0x38);
    if (puVar8 == (undefined8 *)0x0) goto LAB_0103f3b4;
LAB_0103eda8:
    puVar8[6] = 0;
    uVar28 = 0;
    iVar7 = 0;
    puVar8[3] = 0;
    puVar8[2] = 0;
    puVar8[5] = 0;
    puVar8[4] = 0;
    puVar8[1] = 0;
    *puVar8 = 0;
LAB_0103ee48:
    puVar9 = local_88[0];
    uStack_1e4 = 0;
    uStack_1e8 = 0;
    uStack_1ec = 0;
    uStack_1f0 = 0;
    local_98 = 0;
    uStack_a0 = 0;
    uStack_a8 = 0;
    uStack_b0 = 0;
    local_b8 = 0;
    uStack_c0 = 0;
    uStack_c8 = 0;
    uStack_d0 = 0;
    local_d8 = 0;
    uStack_e0 = 0;
    uStack_e8 = 0;
    uStack_f0 = 0;
    local_f8 = 0;
    uStack_100 = 0;
    uStack_108 = 0;
    uStack_110 = 0;
    local_118 = 0;
    uStack_120 = 0;
    local_128 = 0;
    uStack_130 = 0;
    local_138 = 0;
    uStack_140 = 0;
    local_148 = 0;
    uStack_150 = 0;
    local_158 = 0;
    uStack_160 = 0;
    local_168 = 0;
    uStack_170 = 0;
    local_178 = 0;
    uStack_180 = 0;
    local_188 = 0;
    uStack_190 = 0;
    local_198 = 0;
    uStack_1a0 = 0;
    local_1a8 = 0;
    uStack_1b0 = 0;
    local_1b8 = 0;
    uStack_1c0 = 0;
    local_1c8 = 0;
    uStack_1d0 = 0;
    local_1d8 = 0;
    uStack_1e0 = 0;
    local_1f8 = 0;
    uStack_200 = 0;
    uStack_208 = 0;
    uStack_210 = 0;
    puStack_218 = (undefined8 *)0x0;
    local_220 = param_1;
    if (local_88[0] != (undefined8 *)0x0) {
      if (param_1 == 0) {
LAB_0103ee94:
        if (sqlite3Config != 0) {
          iVar6 = (*DAT_01118580)(local_88[0]);
          sqlite3Stat = sqlite3Stat - iVar6;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar9);
      }
      else if (*(long *)(param_1 + 0x2f8) == 0) {
        if (*(undefined8 **)(param_1 + 0x1e8) <= local_88[0]) goto LAB_0103ee94;
        if (local_88[0] < *(undefined8 **)(param_1 + 0x1d8)) {
          if (local_88[0] < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0103ee94;
          uVar11 = *(undefined8 *)(param_1 + 0x1c0);
          *(undefined8 **)(param_1 + 0x1c0) = local_88[0];
          *local_88[0] = uVar11;
        }
        else {
          uVar11 = *(undefined8 *)(param_1 + 0x1d0);
          *(undefined8 **)(param_1 + 0x1d0) = local_88[0];
          *local_88[0] = uVar11;
        }
      }
      else {
        measureAllocationSize(param_1,local_88[0]);
      }
    }
    uVar16 = (ulong)*(uint *)(param_1 + 0x28);
    local_88[0] = (undefined8 *)0x0;
    if (0 < (int)*(uint *)(param_1 + 0x28)) {
      puVar9 = (undefined8 *)(*(long *)(param_1 + 0x20) + 8);
      do {
        puVar20 = (undefined8 *)*puVar9;
        if (puVar20 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar20[1] + 8) = *puVar20;
        }
        uVar16 = uVar16 - 1;
        puVar9 = puVar9 + 4;
      } while (uVar16 != 0);
    }
    puVar9 = (undefined8 *)sqlite3LocateTable(&local_220,0,param_3,param_2);
    if (puVar9 == (undefined8 *)0x0) {
LAB_0103f444:
      if (puStack_218 == (undefined8 *)0x0) {
        iVar7 = 1;
      }
      else {
        iVar7 = 1;
        local_88[0] = puStack_218;
        puStack_218 = (undefined8 *)0x0;
      }
      goto LAB_0103f498;
    }
    if (*(char *)((long)puVar9 + 0x3f) == '\x01') {
      pcVar12 = "cannot open virtual table: %s";
LAB_0103f438:
      sqlite3ErrorMsg(&local_220,pcVar12,param_3);
      goto LAB_0103f444;
    }
    if (*(char *)(puVar9 + 6) < '\0') {
      pcVar12 = "cannot open table without rowid: %s";
      goto LAB_0103f438;
    }
    if (*(char *)((long)puVar9 + 0x3f) == '\x02') {
      pcVar12 = "cannot open view: %s";
      goto LAB_0103f438;
    }
    lVar17 = puVar9[0xc];
    lVar19 = *(long *)(param_1 + 0x20);
    puVar8[6] = puVar9;
    if (lVar17 == 0) {
      lVar21 = -0x8000;
    }
    else {
      lVar21 = -0x100000000;
      plVar10 = (long *)(lVar19 + 0x18);
      do {
        lVar26 = *plVar10;
        lVar21 = lVar21 + 0x100000000;
        plVar10 = plVar10 + 4;
      } while (lVar26 != lVar17);
      lVar21 = lVar21 >> 0x20;
    }
    sVar5 = *(short *)((long)puVar9 + 0x36);
    puVar8[5] = *(undefined8 *)(lVar19 + lVar21 * 0x20);
    if (0 < sVar5) {
      lVar17 = 0;
LAB_0103efa4:
      pbVar22 = *(byte **)(puVar9[1] + lVar17 * 0x10);
      pbVar13 = param_4;
      do {
        bVar3 = *pbVar22;
        if (bVar3 == *pbVar13) {
          if (bVar3 == 0) goto LAB_0103eff8;
        }
        else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar13]) goto LAB_0103efe4;
        pbVar22 = pbVar22 + 1;
        pbVar13 = pbVar13 + 1;
      } while( true );
    }
    lVar17 = 0;
LAB_0103eff8:
    iVar6 = (int)lVar17;
    if (iVar6 == sVar5) {
LAB_0103f408:
      pcVar12 = "no such column: \"%s\"";
LAB_0103f488:
      local_88[0] = (undefined8 *)sqlite3MPrintf(param_1,pcVar12,param_4);
      iVar7 = 1;
      goto LAB_0103f498;
    }
    if (param_6 != 0) {
      if (((*(byte *)(param_1 + 0x31) >> 6 & 1) == 0) || (lVar19 = puVar9[9], lVar19 == 0)) {
        pbVar22 = (byte *)0x0;
      }
      else {
        pbVar22 = (byte *)0x0;
        do {
          uVar16 = (ulong)*(uint *)(lVar19 + 0x28);
          if (0 < (int)*(uint *)(lVar19 + 0x28)) {
            pbVar13 = pbVar22;
            piVar23 = (int *)(lVar19 + 0x40);
            do {
              pbVar22 = (byte *)"foreign key";
              if (*piVar23 != iVar6) {
                pbVar22 = pbVar13;
              }
              uVar16 = uVar16 - 1;
              pbVar13 = pbVar22;
              piVar23 = piVar23 + 4;
            } while (uVar16 != 0);
          }
          lVar19 = *(long *)(lVar19 + 8);
        } while (lVar19 != 0);
      }
      for (lVar19 = puVar9[2]; lVar19 != 0; lVar19 = *(long *)(lVar19 + 0x28)) {
        uVar16 = (ulong)*(ushort *)(lVar19 + 0x5e);
        if (uVar16 != 0) {
          pbVar13 = pbVar22;
          psVar25 = *(short **)(lVar19 + 8);
          do {
            pbVar22 = (byte *)0x1003a10;
            if (iVar6 != *psVar25 && *psVar25 != -2) {
              pbVar22 = pbVar13;
            }
            uVar16 = uVar16 - 1;
            pbVar13 = pbVar22;
            psVar25 = psVar25 + 1;
          } while (uVar16 != 0);
        }
      }
      if (pbVar22 != (byte *)0x0) {
        pcVar12 = "cannot open %s column for writing";
        param_4 = pbVar22;
        goto LAB_0103f488;
      }
    }
    plVar10 = (long *)sqlite3VdbeCreate(&local_220);
    puVar8[3] = plVar10;
    if (plVar10 == (long *)0x0) {
LAB_0103f30c:
      cVar4 = *(char *)(param_1 + 99);
      *(short *)(puVar8 + 1) = (short)lVar17;
      puVar8[4] = param_1;
      if (((cVar4 != '\0') || (iVar7 = blobSeekToRow(puVar8,param_5,local_88), 0x30 < uVar28)) ||
         (iVar7 != 0x11)) goto LAB_0103f474;
      uVar28 = uVar28 + 1;
      goto LAB_0103ee48;
    }
    puVar18 = (undefined4 *)puVar9[0xc];
    if (puVar18 == (undefined4 *)0x0) {
      uVar29 = 0xffff8000;
    }
    else {
      uVar29 = 0xffffffff;
      puVar20 = (undefined8 *)(*(long *)(param_1 + 0x20) + 0x18);
      do {
        puVar24 = (undefined4 *)*puVar20;
        uVar29 = uVar29 + 1;
        puVar20 = puVar20 + 4;
      } while (puVar24 != puVar18);
    }
    iVar6 = (int)plVar10[0x13];
    uVar1 = *puVar18;
    uVar2 = puVar18[1];
    if (iVar6 < *(int *)((long)plVar10 + 0x9c)) {
      puVar18 = (undefined4 *)(plVar10[0x12] + (long)iVar6 * 0x18);
      *(int *)(plVar10 + 0x13) = iVar6 + 1;
      *puVar18 = 2;
      puVar18[1] = uVar29;
      *(undefined8 *)(puVar18 + 4) = 0;
      puVar18[2] = uVar14;
      puVar18[3] = uVar1;
    }
    else {
      iVar6 = growOp3(plVar10,2,uVar29,uVar14);
    }
    if (*(char *)(*plVar10 + 99) == '\0') {
      lVar19 = plVar10[0x12] + (long)iVar6 * 0x18;
      *(undefined1 *)(lVar19 + 1) = 0xfd;
      *(undefined4 *)(lVar19 + 0x10) = uVar2;
    }
    uVar15 = *(uint *)(plVar10 + 0x13);
    if (0 < (int)uVar15) {
      *(undefined2 *)(plVar10[0x12] + (ulong)uVar15 * 0x18 + -0x16) = 1;
    }
    if (*(int *)((long)plVar10 + 0x9c) < (int)(uVar15 + 6)) {
      iVar6 = growOpArray(plVar10);
      if (iVar6 == 0) {
        uVar15 = *(uint *)(plVar10 + 0x13);
        goto LAB_0103f198;
      }
      puVar27 = (undefined1 *)0x0;
    }
    else {
LAB_0103f198:
      puVar27 = (undefined1 *)(plVar10[0x12] + (long)(int)uVar15 * 0x18);
      *(undefined8 *)(puVar27 + 9) = 0;
      *(undefined8 *)(puVar27 + 1) = 0;
      *(undefined8 *)(puVar27 + 0x10) = 0;
      *(undefined8 *)(puVar27 + 0x21) = 0;
      *(undefined8 *)(puVar27 + 0x19) = 0;
      *(undefined8 *)(puVar27 + 0x28) = 0;
      *(undefined8 *)(puVar27 + 0x30) = 0x21;
      lVar19 = plVar10[0x13];
      *(undefined8 *)(puVar27 + 0x40) = 0;
      *(undefined4 *)(puVar27 + 0x4c) = 0;
      *(undefined4 *)(puVar27 + 0x50) = 0;
      *(undefined8 *)(puVar27 + 0x58) = 0;
      *(int *)(puVar27 + 0x38) = (int)lVar19 + 5;
      *(undefined4 *)(puVar27 + 0x3c) = 1;
      puVar27[0x48] = 0x5c;
      *(undefined8 *)(puVar27 + 0x68) = 0;
      *(undefined8 *)(puVar27 + 0x70) = 0;
      *(undefined8 *)(puVar27 + 0x88) = 0;
      *(undefined8 *)(puVar27 + 0x79) = 0;
      *(undefined8 *)(puVar27 + 0x81) = 0;
      puVar27[0x60] = 0x52;
      lVar19 = plVar10[0x13];
      *puVar27 = 0xa7;
      puVar27[0x18] = 100;
      *(undefined4 *)(puVar27 + 0x54) = 1;
      puVar27[0x49] = 0;
      *(undefined2 *)(puVar27 + 0x4a) = 0;
      *(undefined4 *)(puVar27 + 100) = 1;
      puVar27[0x61] = 0;
      *(undefined2 *)(puVar27 + 0x62) = 0;
      puVar27[0x78] = 0x45;
      *(int *)(plVar10 + 0x13) = (int)lVar19 + 6;
    }
    uVar15 = 1 << (ulong)(uVar29 & 0x1f);
    *(uint *)(plVar10 + 0x1a) = *(uint *)(plVar10 + 0x1a) | uVar15;
    if ((uVar29 != 1) &&
       (*(char *)(*(long *)(*(long *)(*plVar10 + 0x20) + (long)(int)uVar29 * 0x20 + 8) + 0x11) !=
        '\0')) {
      *(uint *)((long)plVar10 + 0xd4) = *(uint *)((long)plVar10 + 0xd4) | uVar15;
    }
    if (*(char *)(param_1 + 99) == '\0') {
      uVar1 = *(undefined4 *)(puVar9 + 5);
      cVar4 = *(char *)(*plVar10 + 99);
      *(uint *)(puVar27 + 4) = uVar29;
      *(undefined4 *)(puVar27 + 8) = uVar1;
      *(uint *)(puVar27 + 0xc) = uVar14;
      if ((cVar4 != '\0') ||
         (vdbeChangeP4Full(plVar10,plVar10[0x12] + 0x30,*puVar9,0), *(char *)(param_1 + 99) == '\0')
         ) {
        if (param_6 != 0) {
          puVar27[0x18] = 0x65;
        }
        sVar5 = *(short *)((long)puVar9 + 0x36);
        uVar1 = *(undefined4 *)(puVar9 + 5);
        puVar27[0x19] = 0xfd;
        *(undefined4 *)(puVar27 + 0x20) = uVar1;
        *(uint *)(puVar27 + 0x24) = uVar29;
        *(int *)(puVar27 + 0x28) = sVar5 + 1;
        local_118 = local_118 & 0xffffffffffff0000;
        uStack_1ec = 1;
        uStack_1e8 = 1;
        *(int *)(puVar27 + 0x50) = (int)*(short *)((long)puVar9 + 0x36);
        sqlite3VdbeMakeReady(plVar10,&local_220);
        goto LAB_0103f30c;
      }
    }
    *(short *)(puVar8 + 1) = (short)lVar17;
    puVar8[4] = param_1;
LAB_0103f474:
    if (iVar7 == 0) goto LAB_0103f3ec;
LAB_0103f49c:
    lVar17 = puVar8[3];
    if (lVar17 != 0) {
      if ((*(int *)(lVar17 + 0x24) == 0x319c2973) || (*(int *)(lVar17 + 0x24) == 0x2df20da3)) {
        sqlite3VdbeReset(lVar17);
      }
      sqlite3VdbeDelete(lVar17);
    }
    if (param_1 == 0) {
LAB_0103f518:
      if (sqlite3Config != 0) {
        iVar6 = (*DAT_01118580)(puVar8);
        sqlite3Stat = sqlite3Stat - iVar6;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar8);
    }
    else if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar8) goto LAB_0103f518;
      if (puVar8 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar8 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0103f518;
        uVar11 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar8;
        *puVar8 = uVar11;
      }
      else {
        uVar11 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar8;
        *puVar8 = uVar11;
      }
    }
    else {
      measureAllocationSize(param_1,puVar8);
    }
  }
  puVar8 = local_88[0];
  pcVar12 = (char *)0x0;
  if (local_88[0] != (undefined8 *)0x0) {
    pcVar12 = "%s";
  }
  sqlite3ErrorWithMsg(param_1,iVar7,pcVar12,local_88[0]);
  if (puVar8 == (undefined8 *)0x0) goto LAB_0103f618;
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,puVar8);
      goto LAB_0103f618;
    }
    if (puVar8 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (*(undefined8 **)(param_1 + 0x1d8) <= puVar8) {
        uVar11 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar8;
        *puVar8 = uVar11;
        goto LAB_0103f618;
      }
      if (*(undefined8 **)(param_1 + 0x1e0) <= puVar8) {
        uVar11 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar8;
        *puVar8 = uVar11;
        goto LAB_0103f618;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar6 = (*DAT_01118580)(puVar8);
    sqlite3Stat = sqlite3Stat - iVar6;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar8);
LAB_0103f618:
  sqlite3ParserReset(&local_220);
  if ((iVar7 == 0) && (*(char *)(param_1 + 99) == '\0')) {
    uVar11 = 0;
  }
  else {
    uVar11 = apiHandleError(param_1,iVar7);
  }
  return uVar11;
LAB_0103efe4:
  lVar17 = lVar17 + 1;
  if (lVar17 == sVar5) goto LAB_0103f408;
  goto LAB_0103efa4;
}

