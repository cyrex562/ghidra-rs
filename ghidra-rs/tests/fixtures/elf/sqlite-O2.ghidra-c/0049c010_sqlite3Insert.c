
void sqlite3Insert(long *param_1,long param_2,long param_3,long *param_4,uint param_5,long *param_6)

{
  char cVar1;
  byte bVar2;
  char cVar3;
  short sVar4;
  uint uVar5;
  undefined4 uVar6;
  int iVar7;
  long lVar8;
  uint *puVar9;
  code *pcVar10;
  byte bVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  undefined4 uVar17;
  int iVar18;
  undefined8 *puVar19;
  long lVar20;
  long lVar21;
  long *plVar22;
  long *plVar23;
  long lVar24;
  ulong uVar25;
  ushort *puVar26;
  int *piVar27;
  undefined8 uVar28;
  long *plVar29;
  int iVar30;
  int *piVar31;
  undefined2 uVar32;
  int iVar33;
  char *pcVar34;
  long lVar35;
  undefined8 *puVar36;
  char *pcVar37;
  int iVar38;
  int *piVar39;
  long lVar40;
  undefined1 *puVar41;
  ulong uVar42;
  long lVar43;
  uint uVar44;
  uint uVar45;
  undefined8 *puVar46;
  long *plVar47;
  uint *puVar48;
  ushort uVar49;
  uint uVar50;
  long lVar51;
  long in_FS_OFFSET;
  bool bVar52;
  bool bVar53;
  byte bVar54;
  undefined1 auVar55 [16];
  long *local_260;
  long local_258;
  int *local_238;
  int local_230;
  uint local_22c;
  int local_218;
  undefined1 local_214;
  undefined4 local_208;
  byte local_200;
  long *local_1f8;
  int local_1f0;
  undefined1 local_1d5;
  int local_1d4;
  int local_1d0;
  int local_1cc;
  int local_1bc;
  int local_180;
  undefined4 local_164;
  undefined4 local_160;
  uint local_15c;
  undefined1 local_158 [4];
  int local_154;
  undefined4 local_150;
  int local_14c;
  int local_148;
  undefined8 local_140;
  long *local_128;
  long local_120;
  undefined8 uStack_118;
  undefined8 uStack_110;
  undefined8 uStack_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  char local_e8 [8];
  undefined8 local_e0;
  char *local_d8;
  char local_a0 [44];
  undefined4 local_74;
  short local_70;
  char local_58 [24];
  long local_40;
  
  bVar54 = 0;
  lVar8 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_164 = 0;
  local_160 = 0;
  if ((int)param_1[6] == 0) {
    if (*(char *)(lVar8 + 99) != '\0') {
      sqlite3SrcListDelete(lVar8,param_2);
      goto joined_r0x0049c191;
    }
    if (((param_3 == 0) || ((*(byte *)(param_3 + 5) & 2) == 0)) || (*(long *)(param_3 + 0x50) != 0))
    {
      puVar19 = (undefined8 *)sqlite3SrcListLookup(param_1,param_2);
      local_258 = param_3;
      if (puVar19 != (undefined8 *)0x0) {
        local_238 = (int *)0x0;
        goto LAB_0049c0c2;
      }
      sqlite3SrcListDelete(lVar8,param_2);
      if (param_6 != (long *)0x0) {
        upsertDelete(lVar8);
        piVar27 = (int *)0x0;
        if (param_3 == 0) goto joined_r0x0049eaaa;
        goto LAB_0049c162;
      }
      goto joined_r0x0049cfa2;
    }
    local_238 = *(int **)(param_3 + 0x20);
    *(undefined8 *)(param_3 + 0x20) = 0;
    clearSelect(lVar8,param_3,1);
    puVar19 = (undefined8 *)sqlite3SrcListLookup(param_1,param_2);
    if (puVar19 != (undefined8 *)0x0) {
      local_258 = 0;
LAB_0049c0c2:
      lVar20 = puVar19[0xc];
      puVar36 = *(undefined8 **)(lVar8 + 0x20);
      if (lVar20 == 0) {
        local_230 = -0x8000;
        puVar36 = puVar36 + -0x20000;
      }
      else {
        local_230 = 0;
        if (lVar20 != puVar36[3]) {
          local_230 = 0;
          puVar46 = puVar36;
          do {
            puVar36 = puVar46 + 4;
            local_230 = local_230 + 1;
            plVar29 = puVar46 + 7;
            puVar46 = puVar36;
          } while (lVar20 != *plVar29);
        }
      }
      iVar12 = sqlite3AuthCheck(param_1,0x12,*puVar19,0,*puVar36);
      if (iVar12 == 0) {
        uVar5 = *(uint *)(puVar19 + 6);
        lVar20 = sqlite3TriggersExist(param_1,puVar19,0x7e,0);
        cVar1 = *(char *)((long)puVar19 + 0x3f);
        iVar12 = sqlite3ViewGetColumnNames(param_1,puVar19);
        if ((iVar12 != 0) || (iVar12 = sqlite3IsReadOnly(param_1,puVar19,local_15c), iVar12 != 0))
        goto LAB_0049c121;
        local_260 = (long *)param_1[2];
        if (local_260 == (long *)0x0) {
          if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
            *(undefined1 *)((long)param_1 + 0x23) = 1;
          }
          local_260 = (long *)sqlite3VdbeCreate(param_1);
          if (local_260 == (long *)0x0) goto LAB_0049c121;
        }
        if (*(char *)((long)param_1 + 0x1e) == '\0') {
          *(byte *)((long)local_260 + 0xce) = *(byte *)((long)local_260 + 0xce) | 0x10;
        }
        sqlite3BeginWriteOperation(param_1,lVar20 != 0 || local_258 != 0,local_230);
        if ((((param_4 == (long *)0x0) && (local_258 != 0)) && (param_1[0x2f] == 0)) &&
           (*(long *)(local_258 + 0x68) == 0)) {
          lVar21 = *param_1;
          lVar35 = sqlite3TriggerList_isra_0(lVar21,*(undefined1 *)((long)param_1 + 199),puVar19);
          if ((lVar35 == 0) && (*(char *)((long)puVar19 + 0x3f) != '\x01')) {
            uVar44 = param_5;
            if ((param_5 == 0xb) && (uVar44 = 2, -1 < *(short *)((long)puVar19 + 0x34))) {
              uVar44 = 2;
              if (*(byte *)((long)puVar19 + 0x3e) != 0xb) {
                uVar44 = (uint)*(byte *)((long)puVar19 + 0x3e);
              }
            }
            piVar27 = *(int **)(local_258 + 0x28);
            if ((((*piVar27 == 1) && (*(long *)(piVar27 + 0xc) == 0)) &&
                ((*(long *)(local_258 + 0x30) == 0 &&
                 (((*(long *)(local_258 + 0x48) == 0 && (*(long *)(local_258 + 0x38) == 0)) &&
                  (*(long *)(local_258 + 0x60) == 0)))))) &&
               (((*(long *)(local_258 + 0x50) == 0 && ((*(byte *)(local_258 + 4) & 1) == 0)) &&
                ((**(int **)(local_258 + 0x20) == 1 &&
                 (((**(char **)(*(int **)(local_258 + 0x20) + 2) == -0x4d &&
                   (lVar35 = sqlite3LocateTableItem(param_1,0,piVar27 + 2), lVar35 != 0)) &&
                  ((*(int *)(lVar35 + 0x28) != *(int *)(puVar19 + 5) ||
                   (*(long *)(lVar35 + 0x60) != puVar19[0xc])))))))))) {
              if ((((((byte)((byte)*(uint *)(puVar19 + 6) >> 7 ^ 1) ==
                      (byte)((byte)*(uint *)(lVar35 + 0x30) >> 7 ^ 1)) &&
                    (*(char *)(lVar35 + 0x3f) == '\0')) &&
                   (*(short *)((long)puVar19 + 0x36) == *(short *)(lVar35 + 0x36))) &&
                  (*(short *)((long)puVar19 + 0x34) == *(short *)(lVar35 + 0x34))) &&
                 (((*(uint *)(puVar19 + 6) & 0x10000) == 0 ||
                  ((*(uint *)(lVar35 + 0x30) & 0x10000) != 0)))) {
                for (lVar51 = 0; (int)lVar51 < (int)*(short *)((long)puVar19 + 0x36);
                    lVar51 = lVar51 + 1) {
                  puVar46 = (undefined8 *)(puVar19[1] + lVar51 * 0x10);
                  puVar36 = (undefined8 *)(lVar51 * 0x10 + *(long *)(lVar35 + 8));
                  if (((*(ushort *)((long)puVar36 + 0xe) ^ *(ushort *)((long)puVar46 + 0xe)) & 0x60)
                      != 0) goto LAB_0049c334;
                  if ((*(ushort *)((long)puVar46 + 0xe) & 0x60) != 0) {
                    lVar24 = sqlite3ColumnExpr_isra_0(puVar19,*(undefined2 *)((long)puVar46 + 0xc));
                    lVar40 = sqlite3ColumnExpr_isra_0(lVar35,*(undefined2 *)((long)puVar36 + 0xc));
                    if ((lVar40 == 0) || (lVar24 == 0)) {
                      if (lVar24 != lVar40) goto LAB_0049c334;
                    }
                    else {
                      iVar12 = sqlite3ExprCompare_part_0(0,lVar40,lVar24,0xffffffff);
                      if (iVar12 != 0) goto LAB_0049c334;
                    }
                  }
                  if (*(char *)((long)puVar46 + 9) != *(char *)((long)puVar36 + 9))
                  goto LAB_0049c334;
                  uVar28 = sqlite3ColumnColl_isra_0(*puVar36,*(undefined2 *)((long)puVar36 + 0xe));
                  uVar42 = (ulong)*(ushort *)((long)puVar46 + 0xe);
                  auVar55 = sqlite3ColumnColl_isra_0(*puVar46,uVar42,uVar28);
                  iVar12 = sqlite3_stricmp(auVar55._0_8_,auVar55._8_8_);
                  if ((iVar12 != 0) ||
                     (((*(byte *)(puVar46 + 1) & 0xf) != 0 && ((*(byte *)(puVar36 + 1) & 0xf) == 0))
                     )) goto LAB_0049c334;
                  if (((uVar42 & 0x60) == 0) && (lVar51 != 0)) {
                    lVar24 = sqlite3ColumnExpr_isra_0(puVar19,*(undefined2 *)((long)puVar46 + 0xc));
                    lVar40 = sqlite3ColumnExpr_isra_0(lVar35,*(undefined2 *)((long)puVar36 + 0xc));
                    if (((lVar24 == 0) != (lVar40 == 0)) ||
                       ((lVar24 != 0 &&
                        (iVar12 = strcmp(*(char **)(lVar24 + 8),*(char **)(lVar40 + 8)), iVar12 != 0
                        )))) goto LAB_0049c334;
                  }
                }
                bVar52 = false;
                for (lVar51 = puVar19[2]; lVar51 != 0; lVar51 = *(long *)(lVar51 + 0x28)) {
                  cVar3 = *(char *)(lVar51 + 0x62);
                  lVar24 = *(long *)(lVar35 + 0x10);
                  while( true ) {
                    if (lVar24 == 0) goto LAB_0049c334;
                    iVar12 = xferCompatibleIndex(lVar51,lVar24);
                    if (iVar12 != 0) break;
                    lVar24 = *(long *)(lVar24 + 0x28);
                  }
                  if (((*(int *)(lVar24 + 0x58) == *(int *)(lVar51 + 0x58)) &&
                      (*(long *)(lVar35 + 0x60) == puVar19[0xc])) &&
                     ((DAT_004d92f0 == (code *)0x0 || (iVar12 = (*DAT_004d92f0)(0x19b), iVar12 == 0)
                      ))) goto LAB_0049c334;
                  bVar52 = (bool)(bVar52 | cVar3 != '\0');
                }
                if (((puVar19[4] == 0) ||
                    (iVar12 = sqlite3ExprListCompare
                                        (*(undefined8 *)(lVar35 + 0x20),puVar19[4],0xffffffff),
                    iVar12 == 0)) &&
                   ((((*(ulong *)(lVar21 + 0x30) & 0x4000) == 0 || (puVar19[9] == 0)) &&
                    ((*(ulong *)(lVar21 + 0x30) >> 0x20 & 1) == 0)))) {
                  if (*(long *)(lVar35 + 0x60) == 0) {
                    local_208 = 0xffff8000;
                  }
                  else {
                    local_208 = sqlite3SchemaToIndex_part_0(lVar21);
                  }
                  lVar51 = param_1[2];
                  if (lVar51 == 0) {
                    lVar51 = sqlite3GetVdbe_part_0(param_1);
                  }
                  plVar29 = (long *)param_1[0x14];
                  if ((long *)param_1[0x14] == (long *)0x0) {
                    plVar29 = param_1;
                  }
                  sqlite3CodeVerifySchemaAtToplevel(plVar29,local_208);
                  iVar13 = *(int *)((long)param_1 + 0x34);
                  iVar12 = iVar13 + 1;
                  *(int *)((long)param_1 + 0x34) = iVar13 + 2;
                  iVar14 = autoIncBegin(param_1,local_230,puVar19);
                  if (*(char *)((long)param_1 + 0x1f) == '\0') {
                    local_218 = (int)param_1[7] + 1;
                    *(int *)(param_1 + 7) = local_218;
                  }
                  else {
                    bVar11 = *(char *)((long)param_1 + 0x1f) - 1;
                    *(byte *)((long)param_1 + 0x1f) = bVar11;
                    local_218 = *(int *)((long)param_1 + (ulong)bVar11 * 4 + 200);
                  }
                  sqlite3VdbeAddOp3(lVar51,0x49,0,local_218,0);
                  if (*(char *)((long)param_1 + 0x1f) == '\0') {
                    iVar38 = (int)param_1[7] + 1;
                    *(int *)(param_1 + 7) = iVar38;
                  }
                  else {
                    bVar11 = *(char *)((long)param_1 + 0x1f) - 1;
                    *(byte *)((long)param_1 + 0x1f) = bVar11;
                    iVar38 = *(int *)((long)param_1 + (ulong)bVar11 * 4 + 200);
                  }
                  sqlite3OpenTable(param_1,iVar12,local_230,puVar19,0x65);
                  if ((*(byte *)(lVar21 + 0x2c) & 4) == 0) {
                    if ((((*(short *)((long)puVar19 + 0x34) < 0) && (puVar19[2] != 0)) || (bVar52))
                       || (iVar33 = 0, 1 < uVar44 - 1)) {
                      uVar17 = sqlite3VdbeAddOp3(lVar51,0x26,iVar12,0,0);
                      iVar33 = sqlite3VdbeAddOp3(lVar51,0xb,0,0,0);
                      sqlite3VdbeChangeP2(lVar51,uVar17,*(undefined4 *)(lVar51 + 0x98));
                    }
                  }
                  else {
                    iVar33 = 0;
                  }
                  if ((*(byte *)(lVar35 + 0x30) & 0x80) == 0) {
                    sqlite3OpenTable(param_1,iVar13,local_208,lVar35,100);
                    iVar16 = sqlite3VdbeAddOp3(lVar51,0x26,iVar13,0,0);
                    if (*(short *)((long)puVar19 + 0x34) < 0) {
                      if ((puVar19[2] == 0) && ((*(byte *)(lVar21 + 0x2c) & 8) == 0)) {
                        local_1f0 = sqlite3VdbeAddOp3(lVar51,0x7d,iVar12,iVar38,0);
                      }
                      else {
                        local_1f0 = sqlite3VdbeAddOp3(lVar51,0x85,iVar13,iVar38,0);
                      }
LAB_0049d2b3:
                      local_200 = 0xa9;
                      if ((*(byte *)(lVar21 + 0x2c) & 4) != 0) goto LAB_0049d3c1;
                    }
                    else {
                      local_1f0 = sqlite3VdbeAddOp3(lVar51,0x85,iVar13,iVar38,0);
                      if ((*(byte *)(lVar21 + 0x2c) & 4) == 0) {
                        uVar17 = sqlite3VdbeAddOp3(lVar51,0x21,iVar12,0,iVar38);
                        sqlite3RowidConstraint(param_1,uVar44,puVar19);
                        sqlite3VdbeChangeP2(lVar51,uVar17,*(undefined4 *)(lVar51 + 0x98));
                        if (0 < iVar14) goto LAB_0049d6ef;
                        goto LAB_0049d2b3;
                      }
                      if (0 < iVar14) {
LAB_0049d6ef:
                        sqlite3VdbeAddOp3(param_1[2],0x9d,iVar14,iVar38,0);
                        goto LAB_0049d2b3;
                      }
LAB_0049d3c1:
                      sqlite3VdbeAddOp3(lVar51,0x87,iVar12,0,0);
                      local_200 = 0x98;
                    }
                    sqlite3VdbeAddOp3(lVar51,0x7f,iVar12,iVar13,iVar38);
                    sqlite3VdbeAddOp3(lVar51,0x7e,iVar12,local_218);
                    if ((*(byte *)(lVar21 + 0x2c) & 4) == 0) {
                      sqlite3VdbeChangeP4(lVar51,0xffffffff,puVar19,0xfffffffa);
                    }
                    if (0 < *(int *)(lVar51 + 0x98)) {
                      *(ushort *)
                       (((long)*(int *)(lVar51 + 0x98) + -1) * 0x18 + *(long *)(lVar51 + 0x90) + 2)
                           = (ushort)local_200;
                    }
                    sqlite3VdbeAddOp3(lVar51,5,iVar13,local_1f0);
                    sqlite3VdbeAddOp3(lVar51,0x78,iVar13,0);
                    sqlite3VdbeAddOp3(lVar51,0x78,iVar12,0);
                  }
                  else {
                    sqlite3TableLock(param_1,local_230,*(undefined4 *)(puVar19 + 5),1,*puVar19);
                    sqlite3TableLock(param_1,local_208,*(undefined4 *)(lVar35 + 0x28),0);
                    iVar16 = 0;
                  }
                  for (lVar24 = puVar19[2]; lVar24 != 0; lVar24 = *(long *)(lVar24 + 0x28)) {
                    lVar40 = *(long *)(lVar35 + 0x10);
                    while( true ) {
                      if (lVar40 == 0) {
                    /* WARNING: Does not return */
                        pcVar10 = (code *)invalidInstructionException();
                        (*pcVar10)();
                      }
                      iVar14 = xferCompatibleIndex(lVar24,lVar40);
                      if (iVar14 != 0) break;
                      lVar40 = *(long *)(lVar40 + 0x28);
                    }
                    sqlite3VdbeAddOp3(lVar51,100,iVar13,*(undefined4 *)(lVar40 + 0x58),local_208);
                    sqlite3VdbeSetP4KeyInfo(param_1,lVar40);
                    sqlite3VdbeAddOp3(lVar51,0x65,iVar12,*(undefined4 *)(lVar24 + 0x58));
                    sqlite3VdbeSetP4KeyInfo(param_1,lVar24);
                    if (0 < *(int *)(lVar51 + 0x98)) {
                      *(undefined2 *)
                       (((long)*(int *)(lVar51 + 0x98) + -1) * 0x18 + *(long *)(lVar51 + 0x90) + 2)
                           = 1;
                    }
                    iVar14 = sqlite3VdbeAddOp3(lVar51,0x26,iVar13,0);
                    if ((*(byte *)(lVar21 + 0x2c) & 4) == 0) {
                      uVar49 = 0;
                      if ((*(byte *)(lVar35 + 0x30) & 0x80) != 0) {
                        uVar49 = (ushort)((*(byte *)(lVar24 + 99) & 3) == 2);
                      }
LAB_0049d48f:
                      sqlite3VdbeAddOp3(lVar51,0x84,iVar13,local_218);
                    }
                    else {
                      uVar42 = (ulong)*(ushort *)(lVar40 + 0x60);
                      for (lVar43 = 0;
                          (iVar15 = (int)uVar42, (int)lVar43 < iVar15 &&
                          (*(long *)(*(long *)(lVar40 + 0x40) + lVar43 * 8) != 0));
                          lVar43 = lVar43 + 1) {
                        iVar18 = sqlite3StrICmp("BINARY");
                        iVar15 = (int)uVar42;
                        if (iVar18 != 0) break;
                      }
                      uVar49 = 0;
                      if (iVar15 != (int)lVar43) goto LAB_0049d48f;
                      sqlite3VdbeAddOp3(lVar51,0x87,iVar12,0);
                      uVar49 = 0xff90;
                      sqlite3VdbeAddOp3(lVar51,0x7f,iVar12,iVar13);
                    }
                    sqlite3VdbeAddOp3(lVar51,0x88,iVar12,local_218);
                    if (0 < *(int *)(lVar51 + 0x98)) {
                      *(ushort *)
                       (((long)*(int *)(lVar51 + 0x98) + -1) * 0x18 + *(long *)(lVar51 + 0x90) + 2)
                           = uVar49 & 0xff | 8;
                    }
                    sqlite3VdbeAddOp3(lVar51,5,iVar13,iVar14 + 1);
                    sqlite3VdbeChangeP2(lVar51,iVar14,*(undefined4 *)(lVar51 + 0x98));
                    sqlite3VdbeAddOp3();
                    sqlite3VdbeAddOp3(lVar51,0x78,iVar12,0);
                  }
                  if (iVar16 != 0) {
                    sqlite3VdbeChangeP2(lVar51,iVar16,*(undefined4 *)(lVar51 + 0x98));
                  }
                  if (iVar38 != 0) {
                    sqlite3ReleaseTempReg_part_0(param_1,iVar38);
                  }
                  if (local_218 != 0) {
                    sqlite3ReleaseTempReg_part_0(param_1,local_218);
                  }
                  if (iVar33 == 0) {
                    if (((*(char *)((long)param_1 + 0x1e) == '\0') && (param_1[0x15] == 0)) &&
                       (param_1[0x13] != 0)) {
                      autoIncrementEnd(param_1);
                    }
                    goto LAB_0049c121;
                  }
                  if (param_1[0x13] != 0) {
                    autoIncrementEnd(param_1);
                  }
                  sqlite3VdbeAddOp3(lVar51,0x45,0,0);
                  sqlite3VdbeChangeP2(lVar51,iVar33,*(undefined4 *)(lVar51 + 0x98));
                  sqlite3VdbeAddOp3();
                }
              }
            }
          }
        }
LAB_0049c334:
        iVar13 = autoIncBegin(param_1,local_230,puVar19);
        iVar12 = (int)param_1[7];
        uVar42 = (ulong)(uint)(int)*(short *)((long)puVar19 + 0x36);
        iVar38 = iVar12 + 1;
        iVar14 = iVar12 + 1 + (int)*(short *)((long)puVar19 + 0x36);
        *(int *)(param_1 + 7) = iVar14;
        local_218 = iVar38;
        if (*(char *)((long)puVar19 + 0x3f) == '\x01') {
          local_218 = iVar12 + 2;
          *(int *)(param_1 + 7) = iVar14 + 1;
        }
        bVar52 = (*(ushort *)(puVar19 + 6) & 0x440) == 0;
        if ((param_4 != (long *)0x0) && (lVar21 = (long)(int)param_4[1], 0 < (int)param_4[1])) {
          plVar29 = (long *)*param_4;
          plVar22 = plVar29;
          if ((lVar21 * 0x10 & 0x10U) != 0) {
            *(undefined4 *)(plVar29 + 1) = 0xffffffff;
            plVar22 = plVar29 + 2;
            if (plVar29 + lVar21 * 2 == plVar29 + 2) goto LAB_0049c3f8;
          }
          do {
            *(undefined4 *)(plVar22 + 1) = 0xffffffff;
            plVar23 = plVar22 + 4;
            *(undefined4 *)(plVar22 + 3) = 0xffffffff;
            plVar22 = plVar23;
          } while (plVar29 + lVar21 * 2 != plVar23);
LAB_0049c3f8:
          local_22c = 0xffffffff;
          lVar35 = 0;
          puVar41 = sqlite3UpperToLower;
          plVar22 = plVar29;
LAB_0049c41f:
          lVar51 = lVar35 << 4;
          uVar44 = (uint)uVar42;
          if (0 < (int)uVar44) {
            plVar23 = (long *)puVar19[1];
LAB_0049c441:
            uVar50 = (uint)lVar35;
            uVar45 = 0;
            plVar47 = plVar23;
LAB_0049c450:
            lVar24 = *plVar47;
            lVar40 = 0;
            do {
              bVar11 = *(byte *)(*plVar22 + lVar40);
              bVar2 = *(byte *)(lVar24 + lVar40);
              if (bVar11 == bVar2) {
                if (bVar11 == 0) {
                  sVar4 = *(short *)((long)puVar19 + 0x34);
                  *(uint *)(plVar22 + 1) = uVar45;
                  if ((int)sVar4 == uVar45) {
                    local_22c = uVar50;
                  }
                  if ((*(byte *)((long)plVar47 + 0xe) & 0x60) != 0) {
                    sqlite3ErrorMsg(param_1,"cannot INSERT into generated column \"%s\"",lVar24);
                    goto LAB_0049c121;
                  }
                  bVar52 = (bool)(bVar52 & uVar45 == uVar50);
                  if ((int)uVar44 <= (int)uVar45) goto LAB_0049c842;
                  lVar35 = lVar35 + 1;
                  if (lVar21 == lVar35) goto LAB_0049c8d2;
                  plVar22 = plVar22 + 2;
                  lVar51 = lVar35 * 0x10;
                  goto LAB_0049c441;
                }
              }
              else if (puVar41[bVar11] != puVar41[bVar2]) goto LAB_0049c830;
              lVar40 = lVar40 + 1;
            } while( true );
          }
          local_22c = (uint)lVar35;
          goto LAB_0049c852;
        }
        local_22c = 0xffffffff;
LAB_0049c8d2:
        if (local_258 != 0) {
          iVar12 = (int)param_1[7] + 1;
          iVar14 = (int)local_260[0x13];
          *(int *)(param_1 + 7) = iVar12;
          sqlite3VdbeAddOp3(local_260,0xd,iVar12,0,iVar14 + 1);
          local_14c = 0;
          if (bVar52) {
            local_14c = local_218 + 1;
          }
          goto LAB_0049c92b;
        }
        local_120 = 0;
        uStack_118 = 0;
        uStack_110 = 0;
        uStack_108 = 0;
        uStack_100 = 0;
        local_f8 = 0;
        if (local_238 != (int *)0x0) goto LAB_0049ccc0;
        local_1d4 = 0;
        local_1d0 = 0;
        bVar52 = false;
        local_1f0 = 0;
        iVar12 = -1;
        goto LAB_0049cdd3;
      }
      goto LAB_0049c121;
    }
    sqlite3SrcListDelete(lVar8,param_2);
    if (local_238 != (int *)0x0) {
      piVar27 = (int *)0x0;
      exprListDeleteNN(lVar8,local_238);
      local_258 = 0;
      if (param_6 != (long *)0x0) goto LAB_0049c14d;
      goto LAB_0049c174;
    }
    if (param_6 == (long *)0x0) goto joined_r0x0049d8cf;
    upsertDelete(lVar8);
joined_r0x0049eaaa:
    if (param_4 != (long *)0x0) {
      piVar27 = (int *)0x0;
LAB_0049c1cd:
      sqlite3IdListDelete_part_0(lVar8,param_4);
      goto LAB_0049c1da;
    }
  }
  else {
    sqlite3SrcListDelete(lVar8);
joined_r0x0049c191:
    if (param_6 == (long *)0x0) {
      if (param_3 != 0) {
        clearSelect(lVar8,param_3,1);
      }
    }
    else {
      upsertDelete(lVar8,param_6);
joined_r0x0049cfa2:
      if (param_3 != 0) {
        clearSelect(lVar8,param_3,1);
        goto joined_r0x0049eaaa;
      }
    }
joined_r0x0049d8cf:
    if (param_4 != (long *)0x0) {
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3IdListDelete_part_0(lVar8,param_4);
        return;
      }
      goto LAB_0049d894;
    }
  }
  goto LAB_0049c57e;
LAB_0049c830:
  uVar45 = uVar45 + 1;
  plVar47 = plVar47 + 2;
  if (uVar44 == uVar45) goto LAB_0049c842;
  goto LAB_0049c450;
LAB_0049c842:
  uVar42 = uVar42 & 0xffffffff;
  local_22c = uVar50;
LAB_0049c852:
  uVar28 = *(undefined8 *)((long)plVar29 + lVar51);
  uVar25 = sqlite3IsRowid(uVar28);
  if (((uVar25 & 1) == 0) || (local_200 = (byte)((uVar5 & 0x80) >> 7), local_200 == '\x01')) {
    sqlite3ErrorMsg(param_1,"table %S has no column named %s",param_2 + 8,uVar28);
    *(undefined1 *)((long)param_1 + 0x1d) = 1;
    goto LAB_0049c121;
  }
  lVar35 = lVar35 + 1;
  plVar22 = plVar22 + 2;
  if (lVar21 == lVar35) goto LAB_0049cd0c;
  bVar52 = false;
  goto LAB_0049c41f;
LAB_0049dbc9:
  if ((int)uVar44 <= (int)lVar51) {
LAB_0049dbd6:
    local_1f8[7] = lVar35;
    goto LAB_0049dbdf;
  }
LAB_0049daa0:
  lVar35 = *(long *)(lVar35 + 0x28);
  if (lVar35 == 0) goto LAB_0049dc93;
  goto LAB_0049daad;
LAB_0049cd0c:
  if (local_258 == 0) {
    local_120 = 0;
    uStack_118 = 0;
    uStack_110 = 0;
    uStack_108 = 0;
    uStack_100 = 0;
    local_f8 = 0;
    if (local_238 == (int *)0x0) {
      bVar52 = false;
      local_1d0 = 0;
      local_1f0 = 0;
      local_1d4 = 0;
      iVar12 = -1;
      goto LAB_0049cddb;
    }
LAB_0049ccc0:
    local_f8 = 0;
    uStack_100 = 0;
    uStack_108 = 0;
    uStack_110 = 0;
    uStack_118 = 0;
    local_120 = 0;
    local_1f0 = *local_238;
    local_128 = param_1;
    iVar12 = sqlite3ResolveExprListNames(&local_128);
    if (iVar12 == 0) {
      local_1d4 = 0;
      bVar52 = false;
      iVar12 = -1;
      local_1d0 = 0;
      goto LAB_0049cbc3;
    }
    sqlite3SrcListDelete(lVar8,param_2);
    exprListDeleteNN(lVar8,local_238);
    if (param_6 != (long *)0x0) {
      upsertDelete(lVar8);
    }
    goto joined_r0x0049d8cf;
  }
  iVar12 = (int)param_1[7] + 1;
  iVar14 = (int)local_260[0x13];
  *(int *)(param_1 + 7) = iVar12;
  sqlite3VdbeAddOp3(local_260,0xd,iVar12,0,iVar14 + 1);
  local_14c = 0;
LAB_0049c92b:
  local_148 = (int)*(short *)((long)puVar19 + 0x36);
  local_158[0] = 0xd;
  local_150 = 0;
  local_140 = 0;
  local_154 = iVar12;
  iVar15 = sqlite3Select(param_1,local_258,local_158);
  iVar16 = local_14c;
  iVar33 = local_154;
  if (((iVar15 != 0) || (*(char *)(lVar8 + 99) != '\0')) || ((int)param_1[6] != 0))
  goto LAB_0049c121;
  local_1d4 = local_154;
  local_1d0 = local_14c;
  sqlite3VdbeEndCoroutine(local_260,iVar12);
  if (iVar14 < 0) {
    iVar14 = (int)local_260[0x13] + -1;
  }
  puVar41 = &dummy_68;
  if (*(char *)(*local_260 + 99) == '\0') {
    puVar41 = (undefined1 *)(local_260[0x12] + (long)iVar14 * 0x18);
  }
  *(int *)(puVar41 + 8) = (int)local_260[0x13];
  local_1f0 = **(int **)(local_258 + 0x20);
  if (lVar20 == 0) {
    plVar29 = (long *)param_1[2];
    if (plVar29 == (long *)0x0) {
      plVar29 = (long *)sqlite3GetVdbe_part_0(param_1);
    }
    plVar22 = (long *)0x0;
    if ((*(char *)((long)puVar19 + 0x3f) == '\x01') &&
       (plVar22 = (long *)puVar19[10], plVar22 != (long *)0x0)) {
      do {
        if (*param_1 == *plVar22) break;
        plVar22 = (long *)plVar22[5];
      } while (plVar22 != (long *)0x0);
    }
    bVar52 = false;
    iVar12 = 0;
    if (1 < (int)plVar29[0x13]) {
      lVar21 = 0x18;
      do {
        pcVar34 = &dummy_68;
        if (*(char *)(*plVar29 + 99) == '\0') {
          pcVar34 = (char *)(plVar29[0x12] + lVar21);
        }
        if (*pcVar34 == 'd') {
          if (local_230 == *(int *)(pcVar34 + 0xc)) {
            if (*(int *)(pcVar34 + 8) == *(int *)(puVar19 + 5)) goto LAB_0049ca28;
            for (lVar35 = puVar19[2]; lVar35 != 0; lVar35 = *(long *)(lVar35 + 0x28)) {
              if (*(int *)(pcVar34 + 8) == *(int *)(lVar35 + 0x58)) goto LAB_0049ca28;
            }
          }
        }
        else if ((*pcVar34 == -0x55) && (*(long **)(pcVar34 + 0x10) == plVar22)) goto LAB_0049ca28;
        lVar21 = lVar21 + 0x18;
      } while (lVar21 != (ulong)((int)plVar29[0x13] - 2) * 0x18 + 0x30);
    }
    goto LAB_0049cbc3;
  }
LAB_0049ca28:
  iVar12 = *(int *)((long)param_1 + 0x34);
  *(int *)((long)param_1 + 0x34) = iVar12 + 1;
  cVar3 = *(char *)((long)param_1 + 0x1f);
  if (cVar3 == '\0') {
    iVar14 = (int)param_1[7] + 1;
    iVar15 = iVar14;
LAB_0049e987:
    iVar14 = iVar14 + 1;
    *(int *)(param_1 + 7) = iVar14;
  }
  else {
    bVar11 = cVar3 - 1;
    *(byte *)((long)param_1 + 0x1f) = bVar11;
    iVar15 = *(int *)((long)param_1 + (ulong)bVar11 * 4 + 200);
    if (bVar11 == 0) {
      iVar14 = (int)param_1[7];
      goto LAB_0049e987;
    }
    *(byte *)((long)param_1 + 0x1f) = cVar3 - 2U;
    iVar14 = *(int *)((long)param_1 + (ulong)(byte)(cVar3 - 2U) * 4 + 200);
  }
  sqlite3VdbeAddOp3(local_260,0x73,iVar12,local_1f0,0);
  iVar18 = (int)local_260[0x13];
  if (iVar18 < *(int *)((long)local_260 + 0x9c)) {
    *(int *)(local_260 + 0x13) = iVar18 + 1;
    lVar35 = (long)iVar18;
    lVar21 = local_260[0x12];
    *(undefined8 *)(lVar21 + 8 + lVar35 * 0x18) = 0;
    *(int *)(lVar21 + 4 + lVar35 * 0x18) = iVar33;
    *(undefined8 *)(lVar21 + 0x10 + lVar35 * 0x18) = 0;
    *(undefined4 *)(lVar21 + lVar35 * 0x18) = 0xe;
  }
  else {
    iVar18 = growOp3(local_260,0xe,iVar33,0,0);
  }
  sqlite3VdbeAddOp3(local_260,0x5f,iVar16,local_1f0,iVar15);
  sqlite3VdbeAddOp3(local_260,0x7d,iVar12,iVar14,0);
  sqlite3VdbeAddOp3(local_260,0x7e,iVar12,iVar15,iVar14);
  sqlite3VdbeGoto_isra_0(local_260,iVar18);
  if (iVar18 < 0) {
    iVar18 = (int)local_260[0x13] + -1;
  }
  puVar41 = &dummy_68;
  if (*(char *)(*local_260 + 99) == '\0') {
    puVar41 = (undefined1 *)(local_260[0x12] + (long)iVar18 * 0x18);
  }
  *(int *)(puVar41 + 8) = (int)local_260[0x13];
  if (iVar15 == 0) {
LAB_0049cb9d:
    bVar52 = true;
    if (iVar14 != 0) {
      bVar11 = *(byte *)((long)param_1 + 0x1f);
      if (7 < bVar11) goto LAB_0049eac6;
      *(byte *)((long)param_1 + 0x1f) = bVar11 + 1;
      *(int *)((long)param_1 + (ulong)bVar11 * 4 + 200) = iVar14;
    }
  }
  else {
    bVar11 = *(byte *)((long)param_1 + 0x1f);
    if (bVar11 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar11 + 1;
      *(int *)((long)param_1 + (ulong)bVar11 * 4 + 200) = iVar15;
      goto LAB_0049cb9d;
    }
LAB_0049eac6:
    bVar52 = true;
  }
LAB_0049cbc3:
  if (param_4 == (long *)0x0) {
    if (local_1f0 < 1) {
LAB_0049cdd3:
      if (param_4 != (long *)0x0) goto LAB_0049cddb;
      goto LAB_0049cdef;
    }
    sVar4 = *(short *)((long)puVar19 + 0x34);
    local_22c = (uint)sVar4;
    if (((-1 < (int)local_22c) && ((*(uint *)(puVar19 + 6) & 0x60) != 0)) && (sVar4 != 0)) {
      puVar26 = (ushort *)((long)sVar4 * 0x10 + -2 + puVar19[1]);
      do {
        local_22c = (local_22c - 1) + (uint)((*puVar26 & 0x60) == 0);
        puVar26 = puVar26 + -8;
      } while (puVar26 !=
               (ushort *)((long)sVar4 * 0x10 + -0x12 + puVar19[1] + (ulong)((int)sVar4 - 1) * -0x10)
              );
    }
    iVar14 = (int)*(short *)((long)puVar19 + 0x36);
    if ((*(uint *)(puVar19 + 6) & 0x62) == 0) {
LAB_0049cc6a:
      if (local_1f0 == iVar14) goto LAB_0049cdef;
    }
    else if (0 < *(short *)((long)puVar19 + 0x36)) {
      puVar26 = (ushort *)(puVar19[1] + 0xe);
      iVar33 = 0;
      do {
        iVar33 = (iVar33 + 1) - (uint)((*puVar26 & 0x62) == 0);
        puVar26 = puVar26 + 8;
      } while ((ushort *)(puVar19[1] + 0x1e + (ulong)(iVar14 - 1) * 0x10) != puVar26);
      iVar14 = iVar14 - iVar33;
      goto LAB_0049cc6a;
    }
    sqlite3ErrorMsg(param_1,"table %S has %d columns but %d values were supplied",param_2 + 8,iVar14
                    ,local_1f0);
LAB_0049c121:
    piVar27 = (int *)0x0;
LAB_0049c123:
    sqlite3SrcListDelete(lVar8,param_2);
    if (local_238 != (int *)0x0) {
LAB_0049c138:
      exprListDeleteNN(lVar8,local_238);
    }
    if (param_6 != (long *)0x0) goto LAB_0049c14d;
  }
  else {
LAB_0049cddb:
    if ((int)param_4[1] != local_1f0) {
      sqlite3ErrorMsg(param_1,"%d values for %d columns",local_1f0);
      goto LAB_0049c121;
    }
LAB_0049cdef:
    local_1cc = local_218 + 1;
    local_1bc = 0;
    if ((((*(byte *)(lVar8 + 0x34) & 1) != 0) && (*(char *)((long)param_1 + 0x1e) == '\0')) &&
       ((param_1[0x15] == 0 && (*(char *)((long)param_1 + 0xc5) == '\0')))) {
      local_1bc = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = local_1bc;
      sqlite3VdbeAddOp3(local_260,0x46,0,local_1bc,0);
    }
    piVar27 = (int *)0x0;
    if (cVar1 != '\x02') {
      iVar14 = sqlite3OpenTableAndIndices(param_1,puVar19,0x65,0,0xffffffff,0,&local_164,&local_160)
      ;
      piVar27 = (int *)sqlite3DbMallocRawNN(lVar8,(long)(iVar14 + 2) * 4);
      if (piVar27 == (int *)0x0) goto LAB_0049c121;
      iVar33 = (int)param_1[7];
      if (iVar14 != 0) {
        lVar21 = puVar19[2];
        piVar39 = piVar27;
        do {
          uVar49 = *(ushort *)(lVar21 + 0x60);
          piVar31 = piVar39 + 1;
          lVar21 = *(long *)(lVar21 + 0x28);
          *piVar39 = iVar33 + 1;
          iVar33 = iVar33 + 1 + (uint)uVar49;
          piVar39 = piVar31;
        } while (piVar27 + (long)(iVar14 + 2) + -2 != piVar31);
      }
      *(int *)(param_1 + 7) = iVar33 + 1;
      piVar27[iVar14] = iVar33 + 1;
    }
    uVar17 = local_160;
    if (param_6 == (long *)0x0) {
LAB_0049dd51:
      if (bVar52) {
        iVar14 = (int)local_260[0x13];
        if (iVar14 < *(int *)((long)local_260 + 0x9c)) {
          local_230 = iVar14 + 1;
          *(int *)(local_260 + 0x13) = local_230;
          lVar35 = (long)iVar14;
          lVar21 = local_260[0x12];
          *(undefined8 *)(lVar21 + 8 + lVar35 * 0x18) = 0;
          *(int *)(lVar21 + 4 + lVar35 * 0x18) = iVar12;
          *(undefined8 *)(lVar21 + 0x10 + lVar35 * 0x18) = 0;
          *(undefined4 *)(lVar21 + lVar35 * 0x18) = 0x26;
        }
        else {
          iVar14 = growOp3(local_260,0x26,iVar12,0,0);
          local_230 = (int)local_260[0x13];
        }
      }
      else if (local_258 == 0) {
        local_230 = 0;
        iVar14 = 0;
      }
      else {
        iVar14 = (int)local_260[0x13];
        if (iVar14 < *(int *)((long)local_260 + 0x9c)) {
          *(int *)(local_260 + 0x13) = iVar14 + 1;
          lVar35 = (long)iVar14;
          lVar21 = local_260[0x12];
          *(undefined8 *)(lVar21 + 8 + lVar35 * 0x18) = 0;
          *(int *)(lVar21 + 4 + lVar35 * 0x18) = local_1d4;
          *(undefined8 *)(lVar21 + 0x10 + lVar35 * 0x18) = 0;
          *(undefined4 *)(lVar21 + lVar35 * 0x18) = 0xe;
        }
        else {
          iVar14 = growOp3(local_260,0xe,local_1d4,0,0);
        }
        if (-1 < (int)local_22c) {
          sqlite3VdbeAddOp3(local_260,0x4e,local_22c + local_1d0,local_218,0);
        }
        local_230 = iVar14;
      }
      iVar33 = (int)*(short *)((long)puVar19 + 0x36);
      if (0 < iVar33) {
        iVar16 = 0;
        lVar21 = 0;
        iVar15 = local_1cc;
        do {
          iVar18 = (int)lVar21;
          if (*(short *)((long)puVar19 + 0x34) == iVar18) {
            sqlite3VdbeAddOp3(local_260,0x4a,iVar15,0,0);
            iVar33 = (int)*(short *)((long)puVar19 + 0x36);
            iVar15 = iVar15 + 1;
          }
          else {
            lVar35 = lVar21 * 0x10 + puVar19[1];
            uVar49 = *(ushort *)(lVar35 + 0xe);
            if ((uVar49 & 0x62) == 0) {
              if (param_4 == (long *)0x0) {
                iVar30 = iVar18 - iVar16;
                if (local_1f0 == 0) {
                  uVar49 = *(ushort *)(lVar35 + 0xc);
                  if ((uVar49 != 0) && (*(char *)((long)puVar19 + 0x3f) == '\0')) {
                    piVar39 = (int *)puVar19[10];
                    uVar28 = 0;
                    if (piVar39 != (int *)0x0) {
                      if (*piVar39 < (int)(uint)uVar49) goto LAB_0049e2d5;
                      uVar28 = *(undefined8 *)(piVar39 + (long)(int)(uVar49 - 1) * 6 + 2);
                    }
                    goto LAB_0049e29e;
                  }
                  goto LAB_0049e2d5;
                }
LAB_0049de99:
                if (bVar52) {
                  sqlite3VdbeAddOp3(local_260,0x5c,iVar12,iVar30,iVar15);
                  iVar33 = (int)*(short *)((long)puVar19 + 0x36);
                }
                else if (local_258 == 0) {
                  if (param_1[2] != 0) {
                    sqlite3ExprCode_part_0
                              (param_1,*(undefined8 *)(local_238 + (long)iVar30 * 6 + 2),iVar15);
                    iVar33 = (int)*(short *)((long)puVar19 + 0x36);
                  }
                }
                else if (local_1cc != local_1d0) {
                  sqlite3VdbeAddOp3(local_260,0x4f,iVar30 + local_1d0,iVar15,0);
                  iVar33 = (int)*(short *)((long)puVar19 + 0x36);
                }
                iVar15 = iVar15 + 1;
              }
              else {
LAB_0049de63:
                iVar7 = (int)param_4[1];
                if (0 < iVar7) {
                  iVar30 = 0;
                  piVar39 = (int *)(*param_4 + 8);
                  do {
                    if (*piVar39 == iVar18) {
                      if (iVar30 < iVar7) goto LAB_0049de99;
                      break;
                    }
                    iVar30 = iVar30 + 1;
                    piVar39 = piVar39 + 4;
                  } while (iVar30 != iVar7);
                }
                uVar49 = *(ushort *)(lVar35 + 0xc);
                if ((uVar49 == 0) || (*(char *)((long)puVar19 + 0x3f) != '\0')) {
LAB_0049e2d5:
                  uVar28 = 0;
                }
                else {
                  piVar39 = (int *)puVar19[10];
                  uVar28 = 0;
                  if (piVar39 != (int *)0x0) {
                    if (*piVar39 < (int)(uint)uVar49) goto LAB_0049e2d5;
                    uVar28 = *(undefined8 *)(piVar39 + (long)(int)(uVar49 - 1) * 6 + 2);
                  }
                }
LAB_0049e29e:
                sqlite3ExprCodeFactorable(param_1,uVar28,iVar15);
                iVar33 = (int)*(short *)((long)puVar19 + 0x36);
                iVar15 = iVar15 + 1;
              }
            }
            else {
              iVar16 = iVar16 + 1;
              if ((uVar49 & 0x20) == 0) {
                if ((uVar49 & 0x40) == 0) {
                  if (param_4 != (long *)0x0) goto LAB_0049de63;
                  uVar28 = sqlite3ColumnExpr_isra_0(puVar19,*(undefined2 *)(lVar35 + 0xc));
                  sqlite3ExprCodeFactorable(param_1,uVar28,iVar15);
                  iVar33 = (int)*(short *)((long)puVar19 + 0x36);
                }
                else if ((local_15c & 1) != 0) {
                  sqlite3VdbeAddOp3(local_260,0x4a,iVar15,0,0);
                  iVar33 = (int)*(short *)((long)puVar19 + 0x36);
                }
                iVar15 = iVar15 + 1;
              }
            }
          }
          lVar21 = lVar21 + 1;
        } while ((int)lVar21 < iVar33);
      }
      iVar16 = *(int *)((long)param_1 + 0x44);
      iVar15 = iVar16 + -1;
      *(int *)((long)param_1 + 0x44) = iVar15;
      if ((local_15c & 1) != 0) {
        iVar33 = sqlite3GetTempRange(param_1,iVar33 + 1);
        if ((int)local_22c < 0) {
          sqlite3VdbeAddOp3(local_260,0x46,0xffffffff,iVar33,0);
        }
        else {
          if (bVar52) {
            sqlite3VdbeAddOp3(local_260,0x5c,iVar12,local_22c,iVar33);
          }
          else if (param_1[2] != 0) {
            sqlite3ExprCode_part_0
                      (param_1,*(undefined8 *)(local_238 + (long)(int)local_22c * 6 + 2),iVar33);
          }
          uVar17 = sqlite3VdbeAddOp3(local_260,0x33,iVar33,0,0);
          sqlite3VdbeAddOp3(local_260,0x46,0xffffffff,iVar33,0);
          sqlite3VdbeChangeP2(local_260,uVar17,(int)local_260[0x13]);
          sqlite3VdbeAddOp3();
        }
        sqlite3VdbeAddOp3(local_260,0x4e,local_1cc,iVar33 + 1,*(short *)(puVar19 + 7) + -1);
        if ((*(byte *)(puVar19 + 6) & 0x60) != 0) {
          sqlite3ComputeGeneratedColumns(param_1,iVar33 + 1,puVar19);
        }
        if (cVar1 != '\x02') {
          sqlite3TableAffinity(local_260,puVar19,iVar33 + 1);
        }
        sqlite3CodeRowTrigger
                  (param_1,lVar20,0x7e,0,1,puVar19,(iVar33 - *(short *)((long)puVar19 + 0x36)) + -1,
                   param_5,iVar15);
        iVar18 = *(short *)((long)puVar19 + 0x36) + 1;
        if (*(short *)((long)puVar19 + 0x36) == 0) {
          if (iVar33 != 0) {
            bVar54 = *(byte *)((long)param_1 + 0x1f);
            if (bVar54 < 8) {
              *(byte *)((long)param_1 + 0x1f) = bVar54 + 1;
              *(int *)((long)param_1 + (ulong)bVar54 * 4 + 200) = iVar33;
            }
          }
        }
        else if ((int)param_1[5] < iVar18) {
          *(int *)(param_1 + 5) = iVar18;
          *(int *)((long)param_1 + 0x2c) = iVar33;
        }
      }
      if (cVar1 != '\x02') {
        if (*(char *)((long)puVar19 + 0x3f) == '\x01') {
          sqlite3VdbeAddOp3(local_260,0x49,0,iVar38,0);
        }
        local_1d5 = 0;
        if ((int)local_22c < 0) {
          if ((*(char *)((long)puVar19 + 0x3f) == '\x01') || ((uVar5 & 0x80) != 0)) {
            sqlite3VdbeAddOp3(local_260,0x49,0,local_218,0);
          }
          else {
LAB_0049e78e:
            sqlite3VdbeAddOp3(local_260,0x7d,local_164,local_218,iVar13);
            local_1d5 = 1;
          }
        }
        else {
          if (bVar52) {
            sqlite3VdbeAddOp3(local_260,0x5c,iVar12,local_22c,local_218);
LAB_0049df5e:
            if (*(char *)((long)puVar19 + 0x3f) == '\x01') goto LAB_0049e823;
            uVar17 = sqlite3VdbeAddOp3(local_260,0x33,local_218,0,0);
            sqlite3VdbeAddOp3(local_260,0x7d,local_164,local_218,iVar13);
            sqlite3VdbeChangeP2(local_260,uVar17,(int)local_260[0x13]);
          }
          else {
            if (local_258 != 0) goto LAB_0049df5e;
            if (**(char **)(local_238 + (long)(int)local_22c * 6 + 2) != 'x') {
              if (param_1[2] != 0) {
LAB_0049e7e0:
                sqlite3ExprCode_part_0
                          (param_1,*(char **)(local_238 + (long)(int)local_22c * 6 + 2),local_218);
              }
              goto LAB_0049df5e;
            }
            if (*(char *)((long)puVar19 + 0x3f) != '\x01') goto LAB_0049e78e;
            if (param_1[2] != 0) goto LAB_0049e7e0;
LAB_0049e823:
            sqlite3VdbeAddOp3(local_260,0x32,local_218,(int)local_260[0x13] + 2,0);
          }
          sqlite3VdbeAddOp3(local_260,0xf,local_218,0,0);
        }
        if (0 < iVar13) {
          sqlite3VdbeAddOp3(param_1[2],0x9d,iVar13,local_218,0);
        }
        if ((*(byte *)(puVar19 + 6) & 0x60) != 0) {
          sqlite3ComputeGeneratedColumns(param_1,local_1cc,puVar19);
        }
        uVar6 = local_160;
        uVar17 = local_164;
        if (*(char *)((long)puVar19 + 0x3f) == '\x01') {
          for (plVar29 = (long *)puVar19[10]; (plVar29 != (long *)0x0 && (lVar8 != *plVar29));
              plVar29 = (long *)plVar29[5]) {
          }
          sqlite3VtabMakeWritable(param_1,puVar19);
          sqlite3VdbeAddOp4(local_260,10,1,*(short *)((long)puVar19 + 0x36) + 2,iVar38,plVar29,
                            0xfffffffffffffff4);
          uVar32 = (undefined2)param_5;
          if (param_5 == 0xb) {
            uVar32 = 2;
          }
          if (0 < (int)local_260[0x13]) {
            *(undefined2 *)(((long)(int)local_260[0x13] + -1) * 0x18 + local_260[0x12] + 2) = uVar32
            ;
          }
          plVar29 = (long *)param_1[0x14];
          if ((long *)param_1[0x14] == (long *)0x0) {
            plVar29 = param_1;
          }
          *(undefined1 *)((long)plVar29 + 0x21) = 1;
        }
        else {
          local_128 = (long *)((ulong)local_128 & 0xffffffff00000000);
          local_214 = (undefined1)param_5;
          sqlite3GenerateConstraintChecks
                    (param_1,puVar19,piVar27,local_164,local_160,iVar38,0,~local_22c >> 0x1f,
                     local_214,iVar15,&local_128,0,param_6);
          sqlite3FkCheck(param_1,puVar19,0,iVar38,0,0);
          bVar53 = true;
          if ((int)local_128 != 0) {
            bVar53 = local_260[0x24] == 0;
          }
          sqlite3CompleteInsertion(param_1,puVar19,uVar17,uVar6,iVar38,piVar27,0,local_1d5,bVar53);
        }
      }
      if (local_1bc != 0) {
        sqlite3VdbeAddOp3(local_260,0x54,local_1bc,1,0);
      }
      if (lVar20 != 0) {
        sqlite3CodeRowTrigger
                  (param_1,lVar20,0x7e,0,2,puVar19,
                   (local_218 + -1) - (int)*(short *)((long)puVar19 + 0x36),param_5,iVar15);
      }
      lVar20 = local_260[3];
      if (*(int *)(lVar20 + 0x44) + *(int *)(lVar20 + 0x48) < 0) {
        resizeResolveLabel(lVar20,local_260);
      }
      else {
        *(int *)(*(long *)(lVar20 + 0x50) + (long)-iVar16 * 4) = (int)local_260[0x13];
      }
      if (bVar52) {
        sqlite3VdbeAddOp3(local_260,5,iVar12,local_230,0);
        if (iVar14 < 0) {
          iVar14 = (int)local_260[0x13] + -1;
        }
        puVar41 = &dummy_68;
        if (*(char *)(*local_260 + 99) == '\0') {
          puVar41 = (undefined1 *)((long)iVar14 * 0x18 + local_260[0x12]);
        }
        *(int *)(puVar41 + 8) = (int)local_260[0x13];
        sqlite3VdbeAddOp3(local_260,0x78,iVar12,0,0);
      }
      else if (local_258 != 0) {
        sqlite3VdbeGoto_isra_0(local_260,local_230);
        if (iVar14 < 0) {
          iVar14 = (int)local_260[0x13] + -1;
        }
        puVar41 = &dummy_68;
        if (*(char *)(*local_260 + 99) == '\0') {
          puVar41 = (undefined1 *)((long)iVar14 * 0x18 + local_260[0x12]);
        }
        *(int *)(puVar41 + 8) = (int)local_260[0x13];
      }
      if (((*(char *)((long)param_1 + 0x1e) == '\0') && (param_1[0x15] == 0)) &&
         (param_1[0x13] != 0)) {
        autoIncrementEnd(param_1);
      }
      if (local_1bc != 0) {
        sqlite3VdbeAddOp3(local_260,0x51,local_1bc,1,0);
        lVar20 = *local_260;
        if (((*(ushort *)(local_260 + 0x19) != 0) && (local_260[0x14] != 0)) &&
           (releaseMemArray_part_0(local_260[0x14],(uint)*(ushort *)(local_260 + 0x19) * 2),
           local_260[0x14] != 0)) {
          sqlite3DbFreeNN(lVar20);
        }
        *(undefined2 *)(local_260 + 0x19) = 1;
        lVar21 = sqlite3DbMallocRawNN(lVar20,0x70);
        local_260[0x14] = lVar21;
        if (lVar21 != 0) {
          *(long *)(lVar21 + 0x28) = lVar20;
          *(undefined2 *)(lVar21 + 8) = 1;
          *(undefined4 *)(lVar21 + 0x20) = 0;
          *(long *)(lVar21 + 0x60) = lVar20;
          *(undefined2 *)(lVar21 + 0x40) = 1;
          *(undefined4 *)(lVar21 + 0x58) = 0;
        }
        if (*(char *)(*local_260 + 99) == '\0') {
          sqlite3VdbeMemSetStr(lVar21,"rows inserted",0xffffffffffffffff,1,0);
        }
      }
      goto LAB_0049c123;
    }
    if (*(char *)((long)puVar19 + 0x3f) == '\x01') {
      pcVar34 = (char *)*puVar19;
      pcVar37 = "UPSERT not implemented for virtual table \"%s\"";
LAB_0049cf3e:
      sqlite3ErrorMsg(param_1,pcVar37,pcVar34);
    }
    else {
      if (*(char *)((long)puVar19 + 0x3f) != '\x02') {
        piVar39 = (int *)*param_6;
        if (piVar39 != (int *)0x0) {
          iVar14 = 0;
          if (0 < *piVar39) {
            do {
              if ((*(byte *)((long)piVar39 + (long)iVar14 * 0x18 + 0x19) & 0x20) != 0) {
                if (((char)piVar39[(long)iVar14 * 6 + 6] == '\0') ||
                   (pcVar34 = "LAST", (char)piVar39[(long)iVar14 * 6 + 6] == '\x03')) {
                  pcVar34 = "FIRST";
                }
                pcVar37 = "unsupported use of NULLS %s";
                goto LAB_0049cf3e;
              }
              iVar14 = iVar14 + 1;
            } while (*piVar39 != iVar14);
          }
        }
        *(undefined4 *)(param_2 + 0x48) = local_164;
        lVar21 = CONCAT44(local_164,local_1cc);
        plVar29 = param_6;
        do {
          *(undefined4 *)(plVar29 + 10) = uVar17;
          plVar29[9] = lVar21;
          plVar29[8] = param_2;
          if (piVar39 != (int *)0x0) {
            local_f8 = 0;
            local_180 = 0;
            uStack_118 = 0;
            uStack_110 = 0;
            uStack_108 = 0;
            uStack_100 = 0;
            local_1f8 = plVar29;
            local_128 = param_1;
            local_120 = param_2;
            do {
              if (*local_1f8 == 0) break;
              iVar14 = sqlite3ResolveExprListNames(&local_128);
              if ((iVar14 != 0) ||
                 (iVar14 = sqlite3ResolveExprNames(&local_128,local_1f8[1]), iVar14 != 0)) {
                sqlite3SrcListDelete(lVar8,param_2);
                if (local_238 != (int *)0x0) goto LAB_0049c138;
                goto LAB_0049c14d;
              }
              puVar9 = (uint *)*local_1f8;
              lVar35 = *(long *)(param_2 + 0x28);
              if (((((*(byte *)(lVar35 + 0x30) & 0x80) != 0) || (*puVar9 != 1)) ||
                  (**(char **)(puVar9 + 2) != -0x5a)) ||
                 (*(short *)(*(char **)(puVar9 + 2) + 0x30) != -1)) {
                uVar6 = *(undefined4 *)(param_2 + 0x48);
                pcVar34 = local_e8;
                for (lVar51 = 0x12; lVar51 != 0; lVar51 = lVar51 + -1) {
                  pcVar34[0] = '\0';
                  pcVar34[1] = '\0';
                  pcVar34[2] = '\0';
                  pcVar34[3] = '\0';
                  pcVar34[4] = '\0';
                  pcVar34[5] = '\0';
                  pcVar34[6] = '\0';
                  pcVar34[7] = '\0';
                  pcVar34 = pcVar34 + (ulong)bVar54 * -0x10 + 8;
                }
                local_a0[0] = -0x5a;
                local_e8[0] = 'p';
                lVar35 = *(long *)(lVar35 + 0x10);
                local_d8 = local_a0;
                local_74 = uVar6;
                if (lVar35 != 0) {
LAB_0049daad:
                  if ((*(char *)(lVar35 + 0x62) == '\0') ||
                     (uVar49 = *(ushort *)(lVar35 + 0x5e), *puVar9 != (uint)uVar49))
                  goto LAB_0049daa0;
                  if (*(long *)(lVar35 + 0x48) != 0) {
                    if ((local_1f8[1] == 0) ||
                       (iVar14 = sqlite3ExprCompare_part_0
                                           (param_1,local_1f8[1],*(long *)(lVar35 + 0x48),uVar6),
                       iVar14 != 0)) goto LAB_0049daa0;
                    uVar49 = *(ushort *)(lVar35 + 0x5e);
                  }
                  uVar44 = (uint)uVar49;
                  if (uVar44 != 0) {
                    lVar51 = 0;
                    do {
                      local_e0 = *(undefined8 *)(*(long *)(lVar35 + 0x40) + lVar51 * 8);
                      sVar4 = *(short *)(*(long *)(lVar35 + 8) + lVar51 * 2);
                      if (sVar4 == -2) {
                        pcVar34 = *(char **)(*(long *)(lVar35 + 0x50) + (long)(int)lVar51 * 0x18 + 8
                                            );
                        if (*pcVar34 != 'p') {
                          local_d8 = pcVar34;
                          goto LAB_0049db60;
                        }
                      }
                      else {
                        local_d8 = local_a0;
                        local_70 = sVar4;
LAB_0049db60:
                        pcVar34 = local_e8;
                      }
                      uVar50 = 0;
                      puVar48 = puVar9 + 2;
                      while ((*(long *)puVar48 == 0 ||
                             (iVar14 = sqlite3ExprCompare_part_0
                                                 (param_1,*(long *)puVar48,pcVar34,uVar6),
                             iVar14 == 2))) {
                        uVar50 = uVar50 + 1;
                        puVar48 = puVar48 + 6;
                        if (uVar50 == uVar44) goto LAB_0049dbc9;
                      }
                      if ((int)uVar44 <= (int)uVar50) goto LAB_0049dbc9;
                      lVar51 = lVar51 + 1;
                      if ((int)uVar44 == lVar51) break;
                    } while( true );
                  }
                  goto LAB_0049dbd6;
                }
LAB_0049dc93:
                if (local_1f8[7] == 0) {
                  if ((local_180 == 0) && (local_1f8[4] == 0)) {
                    local_58[0] = '\0';
                  }
                  else {
                    sqlite3_snprintf(0x10,local_58,&DAT_004b816c,local_180 + 1);
                  }
                  pcVar34 = local_58;
                  pcVar37 = 
                  "%sON CONFLICT clause does not match any PRIMARY KEY or UNIQUE constraint";
                  goto LAB_0049cf3e;
                }
              }
LAB_0049dbdf:
              local_180 = local_180 + 1;
              local_1f8 = (long *)local_1f8[4];
            } while (local_1f8 != (long *)0x0);
          }
          plVar29 = (long *)plVar29[4];
          if (plVar29 == (long *)0x0) goto LAB_0049dd51;
          piVar39 = (int *)*plVar29;
        } while( true );
      }
      sqlite3ErrorMsg(param_1,"cannot UPSERT a view");
    }
    sqlite3SrcListDelete(lVar8,param_2);
    if (local_238 != (int *)0x0) {
      exprListDeleteNN(lVar8,local_238);
    }
LAB_0049c14d:
    upsertDelete(lVar8,param_6);
  }
  if (local_258 != 0) {
LAB_0049c162:
    clearSelect(lVar8,local_258,1);
  }
LAB_0049c174:
  if (param_4 != (long *)0x0) goto LAB_0049c1cd;
LAB_0049c1da:
  if (piVar27 != (int *)0x0) {
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
      sqlite3DbFreeNN(lVar8,piVar27);
      return;
    }
    goto LAB_0049d894;
  }
LAB_0049c57e:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_0049d894:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

