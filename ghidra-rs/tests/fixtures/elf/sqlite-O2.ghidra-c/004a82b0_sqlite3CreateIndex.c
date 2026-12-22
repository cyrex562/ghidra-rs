
void sqlite3CreateIndex(long *param_1,undefined8 param_2,long param_3,long param_4,int *param_5,
                       int param_6,long param_7,long param_8,int param_9,int param_10,byte param_11)

{
  ushort *puVar1;
  short *psVar2;
  byte bVar3;
  long lVar4;
  byte *pbVar5;
  code *pcVar6;
  undefined1 uVar7;
  char cVar8;
  int iVar9;
  undefined4 uVar10;
  size_t sVar11;
  undefined8 *puVar12;
  long lVar13;
  undefined8 uVar14;
  undefined8 *puVar15;
  long lVar16;
  char *pcVar17;
  char *pcVar18;
  short sVar19;
  uint uVar20;
  byte *pbVar21;
  char *pcVar22;
  int iVar23;
  uint uVar24;
  ulong uVar25;
  int *piVar26;
  undefined8 uVar27;
  long *plVar28;
  long lVar29;
  undefined8 *puVar30;
  long in_FS_OFFSET;
  byte bVar31;
  long local_188;
  int local_174;
  int *local_170;
  long *local_148;
  char *local_140;
  char *local_138;
  uint local_130;
  long *local_128;
  long *plStack_120;
  code *local_118;
  code *pcStack_110;
  code *local_108;
  undefined4 local_100;
  undefined2 local_fc;
  long **local_f8;
  undefined8 local_f0;
  undefined1 local_e8;
  undefined8 local_e0;
  char *local_d8;
  long *local_d0;
  undefined8 local_c8 [5];
  long local_a0;
  long local_40;
  
  bVar31 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar4 = *param_1;
  local_148 = (long *)0x0;
  local_140 = (char *)0x0;
  if ((((*(char *)(lVar4 + 99) == '\0') && ((int)param_1[6] < 1)) &&
      ((*(char *)((long)param_1 + 0x10c) != '\x01' || (param_11 == 2)))) &&
     (iVar9 = sqlite3ReadSchema(param_1), iVar9 == 0)) {
    if (param_5 != (int *)0x0) {
      iVar9 = 0;
      if (0 < *param_5) {
        do {
          if ((*(byte *)((long)param_5 + (long)iVar9 * 0x18 + 0x19) & 0x20) != 0) {
            if (((char)param_5[(long)iVar9 * 6 + 6] == '\0') ||
               (pcVar17 = "LAST", (char)param_5[(long)iVar9 * 6 + 6] == '\x03')) {
              pcVar17 = "FIRST";
            }
            sqlite3ErrorMsg(param_1,"unsupported use of NULLS %s",pcVar17);
            goto joined_r0x004a83eb;
          }
          iVar9 = iVar9 + 1;
        } while (*param_5 != iVar9);
      }
      if (param_4 != 0) goto LAB_004a84ec;
      puVar15 = (undefined8 *)param_1[0x27];
      if (puVar15 != (undefined8 *)0x0) goto LAB_004a86c9;
joined_r0x004a83eb:
      if (param_8 == 0) goto LAB_004a847d;
      pcVar17 = (char *)0x0;
      sqlite3ExprDeleteNN(lVar4,param_8);
      goto LAB_004a8421;
    }
    if (param_4 != 0) {
LAB_004a84ec:
      local_174 = sqlite3TwoPartName(param_1,param_2,param_3,&local_148);
      if (local_174 == -1) goto LAB_004a8408;
      if (((*(char *)(lVar4 + 0xc5) == '\0') &&
          (lVar16 = sqlite3SrcListLookup(param_1,param_4), *(int *)(param_3 + 8) == 0)) &&
         (lVar16 != 0)) {
        if (*(long *)(lVar16 + 0x60) == *(long *)(*(long *)(lVar4 + 0x20) + 0x38)) {
          local_188 = 0x20;
          local_e8 = true;
          local_174 = 1;
        }
        else {
          local_188 = (long)local_174 << 5;
          local_e8 = local_174 == 1;
        }
      }
      else {
        local_188 = (long)local_174 << 5;
        local_e8 = local_174 == 1;
      }
      puVar15 = (undefined8 *)(local_188 + *(long *)(*param_1 + 0x20));
      local_e0 = *puVar15;
      local_f0 = puVar15[3];
      local_d8 = "index";
      local_fc = 0;
      local_d0 = local_148;
      local_100 = 0;
      local_108 = sqlite3WalkWinDefnDummyCallback;
      local_f8 = &local_128;
      puVar15 = local_c8;
      for (lVar16 = 0x10; lVar16 != 0; lVar16 = lVar16 + -1) {
        *puVar15 = 0;
        puVar15 = puVar15 + (ulong)bVar31 * -2 + 1;
      }
      local_118 = fixExprCb;
      pcStack_110 = fixSelectCb;
      local_128 = param_1;
      plStack_120 = param_1;
      local_a0 = param_4;
      sqlite3WalkSelect(&plStack_120);
      puVar15 = (undefined8 *)sqlite3LocateTableItem(param_1,0,param_4 + 8);
      if (puVar15 == (undefined8 *)0x0) {
        if (param_8 != 0) goto LAB_004a840d;
        if (param_5 != (int *)0x0) goto LAB_004a847d;
        sqlite3SrcListDelete(lVar4,param_4);
        goto LAB_004a844c;
      }
      lVar16 = *(long *)(lVar4 + 0x20);
      if ((local_174 != 1) || (*(long *)(lVar16 + 0x38) == puVar15[0xc])) {
        if ((*(byte *)(puVar15 + 6) & 0x80) == 0) {
          puVar30 = (undefined8 *)(lVar16 + local_188);
          lVar13 = 0;
        }
        else {
          for (lVar13 = puVar15[2]; (lVar13 != 0 && ((*(byte *)(lVar13 + 99) & 3) != 2));
              lVar13 = *(long *)(lVar13 + 0x28)) {
          }
          puVar30 = (undefined8 *)(lVar16 + local_188);
        }
        goto LAB_004a8724;
      }
      pcVar17 = (char *)0x0;
      sqlite3ErrorMsg(param_1,"cannot create a TEMP index on non-TEMP table \"%s\"",*puVar15);
      goto LAB_004a8983;
    }
    puVar15 = (undefined8 *)param_1[0x27];
    if (puVar15 == (undefined8 *)0x0) {
      if (param_8 == 0) {
        if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
          param_4 = 0;
          goto LAB_004a84bc;
        }
        goto LAB_004a9717;
      }
      pcVar17 = (char *)0x0;
      sqlite3ExprDeleteNN(lVar4,param_8);
      goto LAB_004a842d;
    }
LAB_004a86c9:
    lVar16 = puVar15[0xc];
    puVar30 = *(undefined8 **)(lVar4 + 0x20);
    if (lVar16 == 0) {
      local_188 = -0x100000;
      puVar30 = puVar30 + -0x20000;
      local_174 = -0x8000;
      lVar13 = 0;
    }
    else if (lVar16 == puVar30[3]) {
      local_174 = 0;
      lVar13 = 0;
      local_188 = 0;
    }
    else {
      lVar13 = 1;
      puVar12 = puVar30;
      do {
        local_188 = lVar13;
        puVar30 = puVar12 + 4;
        plVar28 = puVar12 + 7;
        lVar13 = local_188 + 1;
        puVar12 = puVar30;
      } while (lVar16 != *plVar28);
      local_174 = (int)local_188;
      local_188 = local_188 << 5;
      lVar13 = 0;
    }
LAB_004a8724:
    plVar28 = local_148;
    pbVar5 = (byte *)*puVar15;
    if (pbVar5 != (byte *)0x0) {
      pcVar17 = "sqlite_";
      pbVar21 = pbVar5;
      do {
        if ((*pbVar21 == 0) ||
           (sqlite3UpperToLower[*pbVar21] != sqlite3UpperToLower[(byte)*pcVar17])) {
          if (sqlite3UpperToLower[*pbVar21] != sqlite3UpperToLower[(byte)*pcVar17])
          goto LAB_004a87a0;
          break;
        }
        pbVar21 = pbVar21 + 1;
        pcVar17 = pcVar17 + 1;
      } while (pbVar21 != pbVar5 + 7);
      if ((*(char *)(lVar4 + 0xc5) != '\0') || (param_4 == 0)) goto LAB_004a87a0;
      sqlite3ErrorMsg(param_1,"table %s may not be indexed",pbVar5);
LAB_004a8980:
      pcVar17 = (char *)0x0;
LAB_004a8983:
      puVar12 = (undefined8 *)puVar15[2];
      local_170 = param_5;
      if (puVar12 != (undefined8 *)0x0) {
LAB_004a898c:
        plVar28 = puVar15 + 2;
LAB_004a8990:
        do {
          param_5 = local_170;
          if (*(char *)((long)puVar12 + 0x62) == '\x05') goto LAB_004a89d9;
          plVar28 = puVar12 + 5;
          puVar12 = (undefined8 *)puVar12[5];
        } while (puVar12 != (undefined8 *)0x0);
      }
      goto joined_r0x004a89e5;
    }
LAB_004a87a0:
    if (*(char *)((long)puVar15 + 0x3f) == '\x02') {
      sqlite3ErrorMsg(param_1,"views may not be indexed");
      goto LAB_004a8980;
    }
    if (*(char *)((long)puVar15 + 0x3f) == '\x01') {
      pcVar17 = (char *)0x0;
      sqlite3ErrorMsg(param_1,"virtual tables may not be indexed");
      goto LAB_004a8983;
    }
    if (local_148 != (long *)0x0) {
      pcVar17 = (char *)sqlite3DbStrNDup(lVar4,*local_148,(int)local_148[1]);
      sqlite3Dequote(pcVar17);
      if (pcVar17 == (char *)0x0) goto LAB_004a8980;
      iVar9 = sqlite3CheckObjectName(param_1,pcVar17,"index",*puVar15);
      if (iVar9 == 0) {
        if (1 < *(byte *)((long)param_1 + 0x10c)) goto LAB_004a8830;
        if ((*(char *)(lVar4 + 0xc5) == '\0') &&
           (lVar16 = sqlite3FindTable(lVar4,pcVar17,0), lVar16 != 0)) {
          sqlite3ErrorMsg(param_1,"there is already a table named %s",pcVar17);
        }
        else {
          uVar14 = *puVar30;
          lVar16 = sqlite3FindIndex(lVar4,pcVar17,uVar14);
          if (lVar16 == 0) goto LAB_004a8a82;
          if (param_10 == 0) {
            sqlite3ErrorMsg(param_1,"index %s already exists",pcVar17);
          }
          else {
            plVar28 = (long *)param_1[0x14];
            if ((long *)param_1[0x14] == (long *)0x0) {
              plVar28 = param_1;
            }
            uVar20 = 1 << ((byte)local_174 & 0x1f);
            if (((*(uint *)((long)plVar28 + 0x74) & uVar20) == 0) &&
               (*(uint *)((long)plVar28 + 0x74) = *(uint *)((long)plVar28 + 0x74) | uVar20,
               local_174 == 1)) {
              sqlite3OpenTempDatabase();
            }
            sqlite3ForceNotReadOnly(param_1);
          }
        }
      }
      goto LAB_004a8983;
    }
    iVar9 = 1;
    for (lVar16 = puVar15[2]; lVar16 != 0; lVar16 = *(long *)(lVar16 + 0x28)) {
      iVar9 = iVar9 + 1;
    }
    pcVar17 = (char *)sqlite3MPrintf(lVar4,"sqlite_autoindex_%s_%d",pbVar5,iVar9);
    if (pcVar17 == (char *)0x0) goto LAB_004a8983;
    if ((*(char *)((long)param_1 + 0x10c) == '\0') ||
       (pcVar17[7] = pcVar17[7] + '\x01', *(byte *)((long)param_1 + 0x10c) < 2)) {
      uVar14 = *puVar30;
LAB_004a8a82:
      if (local_174 == 1) {
        iVar9 = sqlite3AuthCheck(param_1,0x12,"sqlite_temp_master",0);
        if (iVar9 == 0) {
          uVar27 = 3;
          goto LAB_004a8ace;
        }
      }
      else {
        iVar9 = sqlite3AuthCheck(param_1,0x12,"sqlite_master",0);
        if (iVar9 == 0) {
          uVar27 = 1;
LAB_004a8ace:
          iVar9 = sqlite3AuthCheck(param_1,uVar27,pcVar17,*puVar15,uVar14);
          if (iVar9 == 0) goto LAB_004a8830;
        }
      }
      goto LAB_004a8983;
    }
LAB_004a8830:
    if (param_5 != (int *)0x0) {
      if (*(int *)(*param_1 + 0x90) < *param_5) {
        sqlite3ErrorMsg(param_1,"too many columns in %s","index");
      }
      if ((int)param_1[6] == 0) {
        iVar9 = *param_5;
        goto LAB_004a885a;
      }
LAB_004a902a:
      puVar12 = (undefined8 *)puVar15[2];
      local_170 = param_5;
      if (puVar12 == (undefined8 *)0x0) {
        if (param_8 != 0) goto LAB_004a8410;
        goto LAB_004a8421;
      }
      goto LAB_004a898c;
    }
    puVar12 = (undefined8 *)(((long)*(short *)((long)puVar15 + 0x36) + -1) * 0x10 + puVar15[1]);
    local_138 = (char *)*puVar12;
    puVar1 = (ushort *)((long)puVar12 + 0xe);
    *puVar1 = *puVar1 | 8;
    if (local_138 == (char *)0x0) {
      local_130 = 0;
    }
    else {
      sVar11 = strlen(local_138);
      local_130 = (uint)sVar11 & 0x3fffffff;
    }
    uVar14 = sqlite3ExprAlloc(lVar4,0x3b,&local_138,0);
    local_170 = (int *)sqlite3ExprListAppendNew(*param_1,uVar14);
    param_5 = local_170;
    if (local_170 == (int *)0x0) {
      puVar12 = (undefined8 *)puVar15[2];
      if (puVar12 == (undefined8 *)0x0) {
        if (param_8 != 0) goto LAB_004a8410;
        goto LAB_004a842d;
      }
      goto LAB_004a898c;
    }
    iVar9 = *local_170;
    if (param_9 == -1) {
      param_9 = 0;
    }
    *(char *)(local_170 + (long)(iVar9 + -1) * 6 + 6) = (char)param_9;
LAB_004a885a:
    if (iVar9 < 1) {
      iVar23 = 0;
    }
    else {
      piVar26 = param_5 + 2;
      iVar23 = 0;
      do {
        if (**(char **)piVar26 == 'p') {
          pcVar22 = *(char **)(*(char **)piVar26 + 8);
          if (pcVar22 == (char *)0x0) {
            iVar23 = iVar23 + 1;
          }
          else {
            sVar11 = strlen(pcVar22);
            iVar23 = iVar23 + ((uint)sVar11 & 0x3fffffff) + 1;
          }
        }
        piVar26 = piVar26 + 6;
      } while (param_5 + (long)iVar9 * 6 + 2 != piVar26);
    }
    sVar11 = strlen(pcVar17);
    sVar19 = 1;
    if (lVar13 != 0) {
      sVar19 = *(short *)(lVar13 + 0x5e);
    }
    local_170._0_4_ = (uint)sVar11 & 0x3fffffff;
    puVar12 = (undefined8 *)
              sqlite3AllocateIndexObject
                        (lVar4,(int)(short)(sVar19 + (short)iVar9),
                         iVar23 + 1 + ((uint)sVar11 & 0x3fffffff),&local_140);
    pcVar22 = local_140;
    if (*(char *)(lVar4 + 99) != '\0') {
      if (puVar12 == (undefined8 *)0x0) goto LAB_004a902a;
LAB_004a8f7f:
      sqlite3FreeIndex(lVar4,puVar12);
      goto LAB_004a8983;
    }
    *puVar12 = local_140;
    local_140 = local_140 + (int)((uint)local_170 + 1);
    memcpy(pcVar22,pcVar17,(long)(int)((uint)local_170 + 1));
    *(char *)((long)puVar12 + 0x62) = (char)param_6;
    puVar12[3] = puVar15;
    iVar9 = *param_5;
    *(byte *)((long)puVar12 + 99) =
         (param_6 != 0) << 3 | param_11 & 0xb | *(byte *)((long)puVar12 + 99) & 0xf4;
    uVar14 = *(undefined8 *)(*(long *)(lVar4 + 0x20) + 0x18 + local_188);
    sVar19 = (short)iVar9;
    *(short *)((long)puVar12 + 0x5e) = sVar19;
    puVar12[6] = uVar14;
    if (param_8 != 0) {
      sqlite3ResolveSelfReference(param_1,puVar15,2,param_8);
      puVar12[9] = param_8;
      sVar19 = *(short *)((long)puVar12 + 0x5e);
    }
    bVar31 = *(byte *)(puVar30[3] + 0x70);
    local_170 = param_5;
    if (1 < *(byte *)((long)param_1 + 0x10c)) {
      puVar12[10] = param_5;
      local_170 = (int *)0x0;
    }
    if (sVar19 == 0) {
      iVar9 = 0;
    }
    else {
      param_5 = param_5 + 2;
      iVar9 = 0;
      lVar16 = 0;
      do {
        piVar26 = local_170;
        pcVar22 = *(char **)param_5;
        if (*pcVar22 == 't') {
          *pcVar22 = ';';
        }
        else if ((*pcVar22 == 'p') && (**(char **)(pcVar22 + 0x10) == 't')) {
          **(char **)(pcVar22 + 0x10) = ';';
        }
        sqlite3ResolveSelfReference(param_1,puVar15,0x20);
        if ((int)param_1[6] != 0) goto LAB_004a8f77;
        pcVar22 = *(char **)param_5;
        if (pcVar22 == (char *)0x0) {
sqlite3CreateIndex_cold:
                    /* WARNING: Does not return */
          pcVar6 = (code *)invalidInstructionException();
          (*pcVar6)();
        }
        pcVar18 = pcVar22;
        while ((pcVar18[5] & 0x10U) != 0) {
          pcVar18 = *(char **)(pcVar18 + 0x10);
          if (pcVar18 == (char *)0x0) goto sqlite3CreateIndex_cold;
        }
        if (*pcVar18 == -0x5a) {
          sVar19 = *(short *)(pcVar18 + 0x30);
          psVar2 = (short *)(puVar12[1] + lVar16 * 2);
          if (sVar19 < 0) {
            sVar19 = *(short *)((long)puVar15 + 0x34);
            *psVar2 = sVar19;
            if (*pcVar22 != 'p') {
              if (sVar19 < 0) goto LAB_004a8d61;
              puVar30 = (undefined8 *)((long)sVar19 * 0x10 + puVar15[1]);
              goto LAB_004a8e9b;
            }
          }
          else {
            puVar30 = (undefined8 *)((long)sVar19 * 0x10 + puVar15[1]);
            if ((*(byte *)(puVar30 + 1) & 0xf) == 0) {
              *(byte *)((long)puVar12 + 99) = *(byte *)((long)puVar12 + 99) & 0xf7;
            }
            if ((*(byte *)((long)puVar30 + 0xe) & 0x20) != 0) {
              *(byte *)((long)puVar12 + 100) = *(byte *)((long)puVar12 + 100) | 4;
            }
            *psVar2 = sVar19;
            if (*pcVar22 != 'p') {
LAB_004a8e9b:
              if ((*(ushort *)((long)puVar30 + 0xe) & 0x200) == 0) goto LAB_004a8d61;
              pcVar22 = (char *)*puVar30;
              cVar8 = *pcVar22;
              while (cVar8 != '\0') {
                pcVar22 = pcVar22 + 1;
                cVar8 = *pcVar22;
              }
              pcVar18 = pcVar22;
              if ((*(ushort *)((long)puVar30 + 0xe) & 4) != 0) {
                do {
                  pcVar18 = pcVar22 + 1;
                  if (pcVar22[1] == '\0') break;
                  pcVar22 = pcVar22 + 2;
                  pcVar18 = pcVar22;
                } while (*pcVar22 != '\0');
              }
              pcVar18 = pcVar18 + 1;
              goto LAB_004a8d68;
            }
          }
LAB_004a8ef4:
          pcVar22 = *(char **)(pcVar22 + 8);
          if (pcVar22 == (char *)0x0) {
            sVar11 = 1;
          }
          else {
            sVar11 = strlen(pcVar22);
            sVar11 = (ulong)((uint)sVar11 & 0x3fffffff) + 1;
          }
          pcVar18 = memcpy(local_140,pcVar22,sVar11);
          local_140 = pcVar18 + sVar11;
          if (pcVar18 == (char *)0x0) {
            pcVar18 = "BINARY";
          }
        }
        else {
          if ((undefined8 *)param_1[0x27] == puVar15) {
            param_8 = 0;
            sqlite3ErrorMsg(param_1,"expressions prohibited in PRIMARY KEY and UNIQUE constraints");
            param_5 = local_170;
            goto LAB_004a8f7f;
          }
          if (puVar12[10] == 0) {
            local_170 = (int *)0x0;
            puVar12[10] = piVar26;
          }
          *(undefined2 *)(puVar12[1] + lVar16 * 2) = 0xfffe;
          *(byte *)((long)puVar12 + 99) = *(byte *)((long)puVar12 + 99) & 0xf7;
          if (*pcVar22 == 'p') goto LAB_004a8ef4;
LAB_004a8d61:
          pcVar18 = "BINARY";
        }
LAB_004a8d68:
        if ((*(char *)(lVar4 + 0xc5) == '\0') &&
           (lVar29 = sqlite3LocateCollSeq(param_1,pcVar18), lVar29 == 0)) goto LAB_004a8f77;
        lVar29 = puVar12[7];
        *(char **)(puVar12[8] + lVar16 * 8) = pcVar18;
        uVar7 = (undefined1)param_5[4];
        if (bVar31 < 4) {
          uVar7 = 0;
        }
        iVar9 = iVar9 + 1;
        param_5 = param_5 + 6;
        *(undefined1 *)(lVar29 + lVar16) = uVar7;
        lVar16 = lVar16 + 1;
      } while (iVar9 < (int)(uint)*(ushort *)((long)puVar12 + 0x5e));
    }
    if (lVar13 == 0) {
      *(undefined2 *)(puVar12[1] + (long)iVar9 * 2) = 0xffff;
      *(char **)(puVar12[8] + (long)iVar9 * 8) = "BINARY";
    }
    else {
      uVar25 = 0;
      if (*(short *)(lVar13 + 0x5e) != 0) {
        do {
          iVar23 = isDupColumn(puVar12,*(undefined2 *)((long)puVar12 + 0x5e),lVar13,
                               uVar25 & 0xffffffff);
          if (iVar23 == 0) {
            lVar16 = (long)iVar9;
            *(undefined2 *)(puVar12[1] + lVar16 * 2) =
                 *(undefined2 *)(*(long *)(lVar13 + 8) + uVar25 * 2);
            iVar9 = iVar9 + 1;
            *(undefined8 *)(puVar12[8] + lVar16 * 8) =
                 *(undefined8 *)(*(long *)(lVar13 + 0x40) + uVar25 * 8);
            *(undefined1 *)(puVar12[7] + lVar16) =
                 *(undefined1 *)(*(long *)(lVar13 + 0x38) + uVar25);
          }
          else {
            *(short *)(puVar12 + 0xc) = *(short *)(puVar12 + 0xc) + -1;
          }
          uVar25 = uVar25 + 1;
        } while ((int)uVar25 < (int)(uint)*(ushort *)(lVar13 + 0x5e));
      }
    }
    sqlite3DefaultRowEst(puVar12);
    puVar30 = (undefined8 *)param_1[0x27];
    if (puVar30 == (undefined8 *)0x0) {
      estimateIndexWidth(puVar12);
      recomputeColumnsNotIndexed(puVar12);
      if (param_4 != 0) {
        iVar9 = (int)*(short *)((long)puVar15 + 0x36);
        uVar20 = (uint)*(ushort *)(puVar12 + 0xc);
        if (iVar9 <= (int)uVar20) {
          bVar31 = *(byte *)((long)puVar12 + 99) | 0x20;
          *(byte *)((long)puVar12 + 99) = bVar31;
          if (0 < iVar9) goto LAB_004a9321;
          goto LAB_004a937e;
        }
        cVar8 = *(char *)(lVar4 + 0xc5);
        if (*(byte *)((long)param_1 + 0x10c) < 2) {
          if (cVar8 == '\0') goto LAB_004a973e;
          goto LAB_004a94c4;
        }
        goto LAB_004a9398;
      }
      if (*(byte *)((long)param_1 + 0x10c) < 2) {
        if (*(char *)(lVar4 + 0xc5) == '\0') goto LAB_004a973e;
        goto LAB_004a94f6;
      }
LAB_004a946f:
      puVar12[5] = puVar15[2];
      puVar15[2] = puVar12;
LAB_004a93c1:
      plVar28 = puVar15 + 2;
      param_8 = 0;
      goto LAB_004a8990;
    }
    recomputeColumnsNotIndexed();
    if (param_4 != 0) {
      uVar20 = (uint)*(ushort *)(puVar12 + 0xc);
      iVar9 = (int)*(short *)((long)puVar15 + 0x36);
      if (iVar9 <= (int)(uint)*(ushort *)(puVar12 + 0xc)) {
        bVar31 = *(byte *)((long)puVar12 + 99) | 0x20;
        *(byte *)((long)puVar12 + 99) = bVar31;
        if (0 < iVar9) {
LAB_004a9321:
          iVar23 = 0;
          do {
            if (*(short *)((long)puVar15 + 0x34) != iVar23) {
              if (uVar20 == 0) {
LAB_004a9480:
                *(byte *)((long)puVar12 + 99) = bVar31 & 0xdf;
                break;
              }
              do {
                lVar16 = 0;
                while (*(short *)(puVar12[1] + lVar16 * 2) != (short)iVar23) {
                  lVar16 = lVar16 + 1;
                  if (lVar16 == (int)uVar20) goto LAB_004a9480;
                }
                if ((short)lVar16 < 0) goto LAB_004a9480;
                iVar23 = iVar23 + 1;
                if (iVar9 == iVar23) goto LAB_004a9375;
              } while (*(short *)((long)puVar15 + 0x34) != iVar23);
            }
            iVar23 = iVar23 + 1;
          } while (iVar9 != iVar23);
        }
      }
    }
LAB_004a9375:
    if ((puVar30 == puVar15) && (lVar16 = puVar15[2], lVar16 != 0)) {
LAB_004a95ad:
      if (*(ushort *)(lVar16 + 0x5e) != *(ushort *)((long)puVar12 + 0x5e)) goto LAB_004a95a0;
      uVar20 = (uint)*(ushort *)((long)puVar12 + 0x5e);
      if (uVar20 != 0) {
        lVar13 = 0;
LAB_004a95ce:
        uVar24 = (uint)lVar13;
        if (*(short *)(*(long *)(lVar16 + 8) + lVar13 * 2) == *(short *)(puVar12[1] + lVar13 * 2)) {
          lVar29 = 0;
          do {
            bVar31 = *(byte *)(*(long *)(*(long *)(lVar16 + 0x40) + lVar13 * 8) + lVar29);
            bVar3 = *(byte *)(*(long *)(puVar12[8] + lVar13 * 8) + lVar29);
            if (bVar31 == bVar3) {
              if (bVar31 == 0) goto code_r0x004a9620;
            }
            else if (sqlite3UpperToLower[bVar31] != sqlite3UpperToLower[bVar3]) break;
            lVar29 = lVar29 + 1;
          } while( true );
        }
        goto LAB_004a9632;
      }
      goto LAB_004a963b;
    }
LAB_004a937e:
    cVar8 = *(char *)(lVar4 + 0xc5);
    if (*(byte *)((long)param_1 + 0x10c) < 2) {
      if (cVar8 == '\0') {
LAB_004a973e:
        if ((*(char *)(puVar15 + 6) < '\0') && (param_4 == 0)) goto LAB_004a946f;
        lVar16 = param_1[2];
        iVar9 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar9;
        if ((lVar16 != 0) || (lVar16 = sqlite3GetVdbe_part_0(param_1), lVar16 != 0)) {
          sqlite3BeginWriteOperation(param_1,1,local_174);
          uVar10 = sqlite3VdbeAddOp3(lVar16,0xb3,0,0,0);
          *(undefined4 *)(puVar12 + 0xb) = uVar10;
          sqlite3VdbeAddOp3(lVar16,0x91,local_174,iVar9,2);
          if (param_7 == 0) {
            sqlite3NestedParse(param_1,
                               "INSERT INTO %Q.sqlite_master VALUES(\'index\',%Q,%Q,#%d,%Q);",
                               *(undefined8 *)(*(long *)(lVar4 + 0x20) + local_188),*puVar12,
                               *puVar15,iVar9,0,*(long *)(lVar4 + 0x20));
          }
          else {
            iVar23 = ((int)param_1[0x1f] - (int)*plVar28) + (int)param_1[0x20];
            if (*(char *)(*plVar28 + -1 + (long)iVar23) == ';') {
              iVar23 = iVar23 + -1;
            }
            if (param_6 == 0) {
              pcVar22 = "";
            }
            else {
              pcVar22 = " UNIQUE";
            }
            lVar13 = sqlite3MPrintf(lVar4,"CREATE%s INDEX %.*s",pcVar22,iVar23);
            sqlite3NestedParse(param_1,
                               "INSERT INTO %Q.sqlite_master VALUES(\'index\',%Q,%Q,#%d,%Q);",
                               *(undefined8 *)(*(long *)(lVar4 + 0x20) + local_188),*puVar12,
                               *puVar15,iVar9,lVar13);
            if (lVar13 != 0) {
              sqlite3DbFreeNN(lVar4,lVar13);
            }
          }
          if (param_4 != 0) {
            sqlite3RefillIndex(param_1,puVar12,iVar9);
            sqlite3ChangeCookie_isra_0(*param_1,param_1[2],local_174);
            uVar14 = sqlite3MPrintf(lVar4,"name=\'%q\' AND type=\'index\'",*puVar12);
            sqlite3VdbeAddParseSchemaOp(lVar16,local_174,uVar14,0);
            sqlite3VdbeAddOp3(lVar16,0xa4,0,1,0);
          }
          sqlite3VdbeChangeP2(lVar16,*(undefined4 *)(puVar12 + 0xb),*(undefined4 *)(lVar16 + 0x98));
          goto LAB_004a952e;
        }
      }
      else {
        if (param_4 != 0) {
LAB_004a94c4:
          iVar9 = *(int *)(lVar4 + 0xc0);
          puVar30 = *(undefined8 **)(puVar12[3] + 0x10);
          *(int *)(puVar12 + 0xb) = iVar9;
          for (; puVar30 != (undefined8 *)0x0; puVar30 = (undefined8 *)puVar30[5]) {
            if ((*(int *)(puVar30 + 0xb) == iVar9) && (puVar12 != puVar30)) {
              sqlite3ErrorMsg(param_1,"invalid rootpage");
              sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1ca75,
                          "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
              *(undefined4 *)(param_1 + 3) = 0xb;
              goto LAB_004a8f77;
            }
          }
        }
LAB_004a94f6:
        lVar16 = sqlite3HashInsert(puVar12[6] + 0x20,*puVar12,puVar12);
        if (lVar16 == 0) {
          *(uint *)(lVar4 + 0x2c) = *(uint *)(lVar4 + 0x2c) | 1;
LAB_004a952e:
          if ((*(char *)(lVar4 + 0xc5) != '\0') || (param_4 == 0)) goto LAB_004a946f;
          if (*(byte *)((long)param_1 + 0x10c) < 2) goto LAB_004a8f77;
          goto LAB_004a93ac;
        }
        sqlite3OomFault(lVar4);
      }
LAB_004a8f77:
      param_8 = 0;
      param_5 = local_170;
      goto LAB_004a8f7f;
    }
LAB_004a9398:
    if ((cVar8 != '\0') || (param_4 == 0)) goto LAB_004a946f;
LAB_004a93ac:
    param_1[0x28] = (long)puVar12;
    puVar12 = (undefined8 *)puVar15[2];
LAB_004a93b8:
    if (puVar12 != (undefined8 *)0x0) goto LAB_004a93c1;
    if (local_170 == (int *)0x0) {
      sqlite3SrcListDelete(lVar4,param_4);
    }
    else {
      exprListDeleteNN(lVar4);
      sqlite3SrcListDelete(lVar4,param_4);
    }
    goto LAB_004a8440;
  }
LAB_004a8408:
  if (param_8 != 0) {
LAB_004a840d:
    pcVar17 = (char *)0x0;
    goto LAB_004a8410;
  }
  if (param_5 == (int *)0x0) {
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
LAB_004a84bc:
      sqlite3SrcListDelete(lVar4,param_4);
      return;
    }
    goto LAB_004a9717;
  }
LAB_004a847d:
  exprListDeleteNN(lVar4,param_5);
  sqlite3SrcListDelete(lVar4,param_4);
  goto LAB_004a844c;
code_r0x004a9620:
  lVar13 = lVar13 + 1;
  if ((int)uVar20 <= (int)lVar13) goto LAB_004a962e;
  goto LAB_004a95ce;
LAB_004a962e:
  uVar24 = uVar24 + 1;
LAB_004a9632:
  if (uVar24 == uVar20) {
LAB_004a963b:
    if (*(char *)(lVar16 + 0x62) != *(char *)((long)puVar12 + 0x62)) {
      if ((*(char *)((long)puVar12 + 0x62) != '\v') && (*(char *)(lVar16 + 0x62) != '\v')) {
        sqlite3ErrorMsg(param_1,"conflicting ON CONFLICT clauses specified",0);
      }
      if (*(char *)(lVar16 + 0x62) == '\v') {
        *(undefined1 *)(lVar16 + 0x62) = *(undefined1 *)((long)puVar12 + 0x62);
      }
    }
    if (param_11 == 2) {
      *(byte *)(lVar16 + 99) = *(byte *)(lVar16 + 99) & 0xfc | 2;
    }
    if (*(byte *)((long)param_1 + 0x10c) < 2) goto LAB_004a8f77;
    puVar12[5] = param_1[0x28];
    param_1[0x28] = (long)puVar12;
    puVar12 = (undefined8 *)puVar15[2];
    goto LAB_004a93b8;
  }
LAB_004a95a0:
  lVar16 = *(long *)(lVar16 + 0x28);
  if (lVar16 == 0) goto LAB_004a937e;
  goto LAB_004a95ad;
LAB_004a89d9:
  while ((lVar16 = puVar12[5], lVar16 != 0 && (*(char *)(lVar16 + 0x62) != '\x05'))) {
    *plVar28 = lVar16;
    plVar28 = (long *)(lVar16 + 0x28);
    puVar12[5] = *(undefined8 *)(lVar16 + 0x28);
    *(undefined8 **)(lVar16 + 0x28) = puVar12;
  }
joined_r0x004a89e5:
  if (param_8 != 0) {
LAB_004a8410:
    sqlite3ExprDeleteNN(lVar4,param_8);
  }
  if (param_5 != (int *)0x0) {
LAB_004a8421:
    exprListDeleteNN(lVar4,param_5);
  }
LAB_004a842d:
  sqlite3SrcListDelete(lVar4,param_4);
  if (pcVar17 != (char *)0x0) {
LAB_004a8440:
    sqlite3DbFreeNN(lVar4,pcVar17);
  }
LAB_004a844c:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_004a9717:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

