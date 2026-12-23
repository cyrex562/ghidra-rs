
void sqlite3CreateIndex(long *param_1,long *param_2,long *param_3,long param_4,uint *param_5,
                       int param_6,long param_7,ulong param_8,int param_9,int param_10,byte param_11
                       )

{
  bool bVar1;
  uint uVar2;
  undefined1 uVar3;
  ____u8 puVar4;
  byte bVar5;
  short sVar6;
  ushort uVar7;
  uint uVar8;
  int iVar9;
  undefined4 uVar10;
  undefined8 *puVar11;
  c_char *pcVar12;
  usize uVar13;
  undefined8 *puVar14;
  ____u8 puVar15;
  char *pcVar16;
  undefined8 uVar17;
  char *pcVar18;
  char cVar19;
  int iVar20;
  uint uVar21;
  ulong uVar22;
  long lVar23;
  long lVar24;
  uint *puVar25;
  undefined8 *puVar26;
  long *plVar27;
  long lVar28;
  undefined1 *puVar29;
  ushort uVar30;
  uint uVar31;
  byte *pbVar32;
  byte *pbVar33;
  long lVar34;
  c_char *s;
  uint *puVar35;
  ulong uVar36;
  uint *local_1a0;
  ____u8 local_190;
  long *local_180;
  ulong local_168;
  ____u8 local_158;
  long *local_150;
  long *local_148;
  code *pcStack_140;
  code *local_138;
  code *pcStack_130;
  undefined4 local_128;
  undefined2 local_124;
  long **local_120;
  undefined8 uStack_118;
  undefined1 local_110;
  undefined8 local_108;
  char *local_100;
  long *plStack_f8;
  c_char *local_f0;
  undefined8 uStack_e8;
  undefined8 uStack_e0;
  undefined8 uStack_d8;
  undefined8 local_d0;
  long lStack_c8;
  undefined8 uStack_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 uStack_a0;
  undefined8 uStack_98;
  undefined8 local_90;
  undefined8 uStack_88;
  undefined8 uStack_80;
  undefined8 uStack_78;
  
  lVar34 = *param_1;
  local_158 = (____u8)0x0;
  if (((*(char *)(lVar34 + 99) == '\0') && ((int)param_1[6] < 1)) &&
     ((param_11 == 2 || (*(char *)((long)param_1 + 0x10c) != '\x01')))) {
    if (*(char *)(lVar34 + 0xc5) == '\0') {
      uVar8 = *(uint *)(lVar34 + 0x2c);
      lVar23 = *(long *)(*(long *)(lVar34 + 0x20) + 0x18);
      *(undefined1 *)(lVar34 + 0x60) = *(undefined1 *)(lVar23 + 0x71);
      if (((*(byte *)(lVar23 + 0x72) & 1) == 0) &&
         (iVar9 = sqlite3InitOne(lVar34,0,param_1 + 1,0), iVar9 != 0)) {
LAB_0108a394:
        *(int *)(param_1 + 3) = iVar9;
        s = (c_char *)0x0;
        *(int *)(param_1 + 6) = (int)param_1[6] + 1;
        goto LAB_0108a584;
      }
      uVar31 = *(uint *)(lVar34 + 0x28);
      if (1 < (int)uVar31) {
        lVar23 = (ulong)uVar31 * 0x20 + -8;
        uVar22 = (ulong)uVar31;
        do {
          if (((*(ushort *)(*(long *)(*(long *)(lVar34 + 0x20) + lVar23) + 0x72) & 1) == 0) &&
             (iVar9 = sqlite3InitOne(lVar34,(int)uVar22 + -1,param_1 + 1,0), iVar9 != 0))
          goto LAB_0108a394;
          lVar23 = lVar23 + -0x20;
          bVar1 = 2 < uVar22;
          uVar22 = uVar22 - 1;
        } while (bVar1);
      }
      if ((uVar8 & 1) == 0) {
        *(uint *)(lVar34 + 0x2c) = *(uint *)(lVar34 + 0x2c) & 0xfffffffe;
      }
      if (*(char *)(lVar34 + 0x6b) != '\0') {
        *(uint *)(lVar34 + 0x2c) = *(uint *)(lVar34 + 0x2c) | 0x10;
      }
    }
    if ((param_5 != (uint *)0x0) && (uVar22 = (ulong)*param_5, 0 < (int)*param_5)) {
      pbVar32 = (byte *)((long)param_5 + 0x19);
      do {
        if ((*pbVar32 >> 5 & 1) != 0) {
          pcVar16 = "FIRST";
          if (pbVar32[-1] != 3 && pbVar32[-1] != 0) {
            pcVar16 = "LAST";
          }
          sqlite3ErrorMsg(param_1,"unsupported use of NULLS %s",pcVar16);
          goto LAB_0108a580;
        }
        uVar22 = uVar22 - 1;
        pbVar32 = pbVar32 + 0x18;
      } while (uVar22 != 0);
    }
    if (param_4 == 0) {
      puVar11 = (undefined8 *)param_1[0x27];
      if (puVar11 != (undefined8 *)0x0) {
        if (puVar11[0xc] == 0) {
          local_180 = (long *)0x0;
          lVar23 = 0;
          uVar8 = 0xffff8000;
        }
        else {
          uVar8 = 0xffffffff;
          plVar27 = (long *)(*(long *)(lVar34 + 0x20) + 0x18);
          do {
            lVar23 = *plVar27;
            uVar8 = uVar8 + 1;
            plVar27 = plVar27 + 4;
          } while (lVar23 != puVar11[0xc]);
          local_180 = (long *)0x0;
LAB_0108a68c:
          lVar23 = 0;
        }
LAB_0108a6c4:
        uVar17 = *puVar11;
        lVar28 = *(long *)(lVar34 + 0x20);
        iVar9 = sqlite3_strnicmp(uVar17,"sqlite_",7);
        if (((iVar9 == 0) && (param_4 != 0)) && (*(char *)(lVar34 + 0xc5) == '\0')) {
          pcVar16 = "table %s may not be indexed";
LAB_0108a724:
          sqlite3ErrorMsg(param_1,pcVar16,uVar17);
LAB_0108a738:
          s = (c_char *)0x0;
        }
        else {
          if (*(char *)((long)puVar11 + 0x3f) == '\x01') {
            pcVar16 = "virtual tables may not be indexed";
LAB_0108a734:
            sqlite3ErrorMsg(param_1,pcVar16);
            goto LAB_0108a738;
          }
          if (*(char *)((long)puVar11 + 0x3f) == '\x02') {
            pcVar16 = "views may not be indexed";
            goto LAB_0108a734;
          }
          lVar24 = (long)(int)uVar8;
          puVar26 = (undefined8 *)(lVar28 + lVar24 * 0x20);
          local_168 = param_8;
          if (local_180 == (long *)0x0) {
            lVar28 = puVar11[2];
            if (lVar28 == 0) {
              iVar9 = 1;
            }
            else {
              iVar9 = 1;
              do {
                lVar28 = *(long *)(lVar28 + 0x28);
                iVar9 = iVar9 + 1;
              } while (lVar28 != 0);
            }
            s = (c_char *)sqlite3MPrintf(lVar34,"sqlite_autoindex_%s_%d",uVar17,iVar9);
            if (s == (c_char *)0x0) goto LAB_0108b23c;
            if ((*(char *)((long)param_1 + 0x10c) == '\0') ||
               (s[7] = s[7] + 1, *(byte *)((long)param_1 + 0x10c) < 2)) {
LAB_0108a880:
              uVar17 = *puVar26;
              pcVar16 = "sqlite_temp_master";
              if (uVar8 != 1) {
                pcVar16 = "sqlite_master";
              }
              iVar9 = sqlite3AuthCheck(param_1,0x12,pcVar16,0,uVar17);
              if (iVar9 == 0) {
                uVar10 = 3;
                if (uVar8 != 1) {
                  uVar10 = 1;
                }
                iVar9 = sqlite3AuthCheck(param_1,uVar10,s,*puVar11,uVar17);
                if (iVar9 == 0) goto LAB_0108a8e0;
              }
              goto LAB_0108b23c;
            }
LAB_0108a8e0:
            if (param_5 == (uint *)0x0) {
              lVar28 = puVar11[1] + (long)*(short *)((long)puVar11 + 0x36) * 0x10;
              local_f0 = *(c_char **)(lVar28 + -0x10);
              *(ushort *)(lVar28 + -2) = *(ushort *)(lVar28 + -2) | 8;
              if (local_f0 == (c_char *)0x0) {
                uVar31 = 0;
              }
              else {
                uVar13 = strlen(local_f0);
                uVar31 = (uint)uVar13 & 0x3fffffff;
              }
              uStack_e8 = CONCAT44(uStack_e8._4_4_,uVar31);
              uVar17 = sqlite3ExprAlloc(lVar34,0x3b,&local_f0,0);
              param_5 = (uint *)sqlite3ExprListAppendNew(*param_1,uVar17);
              if (param_5 != (uint *)0x0) {
                uVar31 = *param_5;
                iVar9 = 0;
                if (param_9 != -1) {
                  iVar9 = param_9;
                }
                *(char *)(param_5 + (long)(int)uVar31 * 6) = (char)iVar9;
                goto LAB_0108a9ac;
              }
              goto LAB_0108b23c;
            }
            if (*(int *)(*param_1 + 0x90) < (int)*param_5) {
              sqlite3ErrorMsg(param_1,"too many columns in %s","index");
            }
            if ((int)param_1[6] != 0) goto LAB_0108b23c;
            uVar31 = *param_5;
LAB_0108a9ac:
            if ((int)uVar31 < 1) {
              iVar9 = 1;
            }
            else {
              iVar9 = 0;
              uVar22 = (ulong)uVar31;
              puVar35 = param_5 + 2;
              do {
                if (**(char **)puVar35 == 'p') {
                  pcVar12 = *(c_char **)(*(char **)puVar35 + 8);
                  if (pcVar12 == (c_char *)0x0) {
                    iVar20 = 1;
                  }
                  else {
                    uVar13 = strlen(pcVar12);
                    iVar20 = ((uint)uVar13 & 0x3fffffff) + 1;
                  }
                  iVar9 = iVar20 + iVar9;
                }
                uVar22 = uVar22 - 1;
                puVar35 = puVar35 + 6;
              } while (uVar22 != 0);
              iVar9 = iVar9 + 1;
            }
            uVar13 = strlen(s);
            uVar2 = (uint)uVar13 & 0x3fffffff;
            if (lVar23 == 0) {
              uVar21 = 1;
            }
            else {
              uVar21 = (uint)*(ushort *)(lVar23 + 0x5e);
            }
            puVar14 = (undefined8 *)
                      sqlite3AllocateIndexObject(lVar34,uVar21 + uVar31,uVar2 + iVar9,&local_158);
            puVar15 = local_158;
            local_1a0 = param_5;
            if (*(char *)(lVar34 + 99) != '\0') {
joined_r0x0108aa50:
              param_5 = local_1a0;
              if (puVar14 != (undefined8 *)0x0) {
LAB_0108b230:
                sqlite3FreeIndex(lVar34,puVar14);
                param_5 = local_1a0;
              }
              goto LAB_0108b23c;
            }
            uVar22 = (ulong)(uVar2 + 1);
            local_190 = local_158 + uVar22;
            *puVar14 = local_158;
            local_158 = local_158 + uVar22;
            memcpyFast(puVar15,s,uVar22);
            puVar14[3] = puVar11;
            *(char *)((long)puVar14 + 0x62) = (char)param_6;
            uVar30 = 0;
            if (param_6 != 0) {
              uVar30 = 8;
            }
            *(ushort *)((long)puVar14 + 99) =
                 uVar30 | param_11 | *(ushort *)((long)puVar14 + 99) & 0xfff4;
            puVar14[6] = *(undefined8 *)(*(long *)(lVar34 + 0x20) + lVar24 * 0x20 + 0x18);
            *(short *)((long)puVar14 + 0x5e) = (short)*param_5;
            if (param_8 != 0) {
              sqlite3ResolveSelfReference(param_1,puVar11,2,param_8,0);
              puVar14[9] = param_8;
            }
            bVar5 = *(byte *)(puVar26[3] + 0x70);
            if (1 < *(byte *)((long)param_1 + 0x10c)) {
              local_1a0 = (uint *)0x0;
              puVar14[10] = param_5;
            }
            if (*(short *)((long)puVar14 + 0x5e) == 0) {
              local_168 = 0;
            }
            else {
              param_5 = param_5 + 2;
              local_168 = 0;
              do {
                puVar35 = local_1a0;
                pcVar18 = *(char **)param_5;
                pcVar16 = pcVar18;
                if ((*pcVar18 == 't') ||
                   ((*pcVar18 == 'p' && (pcVar16 = *(char **)(pcVar18 + 0x10), *pcVar16 == 't')))) {
                  *pcVar16 = ';';
                }
                sqlite3ResolveSelfReference(param_1,puVar11,0x20,pcVar18,0);
                if ((int)param_1[6] != 0) {
LAB_0108ad30:
                  local_168 = 0;
                  local_158 = local_190;
                  goto LAB_0108b230;
                }
                puVar25 = param_5;
                do {
                  pcVar16 = *(char **)puVar25;
                  puVar25 = (uint *)(pcVar16 + 0x10);
                } while (((byte)pcVar16[5] >> 4 & 1) != 0);
                if (*pcVar16 == -0x5a) {
                  sVar6 = *(short *)(pcVar16 + 0x30);
                  uVar22 = (ulong)sVar6;
                  if (sVar6 < 0) {
                    uVar22 = (ulong)*(short *)((long)puVar11 + 0x34);
                  }
                  else {
                    lVar28 = puVar11[1];
                    if ((*(byte *)(lVar28 + (ulong)(uint)(int)sVar6 * 0x10 + 8) & 0xf) == 0) {
                      *(ushort *)((long)puVar14 + 99) = *(ushort *)((long)puVar14 + 99) & 0xfff7;
                      lVar28 = puVar11[1];
                    }
                    if ((*(ushort *)(lVar28 + uVar22 * 0x10 + 0xe) >> 5 & 1) != 0) {
                      *(ushort *)((long)puVar14 + 99) = *(ushort *)((long)puVar14 + 99) | 0x400;
                    }
                  }
                  *(short *)(puVar14[1] + local_168 * 2) = (short)uVar22;
                  pcVar16 = *(char **)param_5;
                  if (*pcVar16 == 'p') {
LAB_0108aca4:
                    pcVar12 = *(c_char **)(pcVar16 + 8);
                    if (pcVar12 == (c_char *)0x0) {
                      uVar13 = 1;
                    }
                    else {
                      uVar13 = strlen(pcVar12);
                      uVar13 = (uVar13 & 0x3fffffff) + 1;
                    }
                    memcpyFast(local_190,pcVar12,uVar13);
                    puVar15 = local_190;
                    local_190 = local_190 + uVar13;
                  }
                  else {
                    if ((int)uVar22 < 0) goto LAB_0108acdc;
                    puVar15 = (____u8)sqlite3ColumnColl(puVar11[1] + (uVar22 & 0xffffffff) * 0x10);
                  }
                }
                else {
                  if (puVar11 == (undefined8 *)param_1[0x27]) {
                    local_158 = local_190;
                    sqlite3ErrorMsg(param_1,
                                    "expressions prohibited in PRIMARY KEY and UNIQUE constraints");
                    local_168 = 0;
                    goto LAB_0108b230;
                  }
                  if (puVar14[10] == 0) {
                    local_1a0 = (uint *)0x0;
                    puVar14[10] = puVar35;
                  }
                  *(undefined2 *)(puVar14[1] + local_168 * 2) = 0xfffe;
                  *(ushort *)((long)puVar14 + 99) = *(ushort *)((long)puVar14 + 99) & 0xfff7;
                  pcVar16 = *(char **)param_5;
                  if (*pcVar16 == 'p') goto LAB_0108aca4;
LAB_0108acdc:
                  puVar15 = (____u8)0x0;
                }
                puVar4 = (____u8)"BINARY";
                if (puVar15 != (____u8)0x0) {
                  puVar4 = puVar15;
                }
                if ((*(char *)(lVar34 + 0xc5) == '\0') &&
                   (lVar28 = sqlite3LocateCollSeq(param_1,puVar4), lVar28 == 0)) goto LAB_0108ad30;
                *(____u8 *)(puVar14[8] + local_168 * 8) = puVar4;
                puVar35 = param_5 + 4;
                param_5 = param_5 + 6;
                uVar3 = (char)*puVar35;
                if (bVar5 < 4) {
                  uVar3 = 0;
                }
                *(undefined1 *)(puVar14[7] + local_168) = uVar3;
                local_168 = local_168 + 1;
              } while (local_168 < *(ushort *)((long)puVar14 + 0x5e));
            }
            local_158 = local_190;
            if (lVar23 == 0) {
              *(undefined2 *)(puVar14[1] + local_168 * 2) = 0xffff;
              *(char **)(puVar14[8] + local_168 * 8) = "BINARY";
            }
            else {
              uVar22 = (ulong)*(ushort *)(lVar23 + 0x5e);
              if (*(ushort *)(lVar23 + 0x5e) != 0) {
                uVar36 = 0;
                do {
                  iVar9 = isDupColumn(puVar14,*(undefined2 *)((long)puVar14 + 0x5e),lVar23,
                                      uVar36 & 0xffffffff);
                  if (iVar9 == 0) {
                    *(undefined2 *)(puVar14[1] + local_168 * 2) =
                         *(undefined2 *)(*(long *)(lVar23 + 8) + uVar36 * 2);
                    *(undefined8 *)(puVar14[8] + local_168 * 8) =
                         *(undefined8 *)(*(long *)(lVar23 + 0x40) + uVar36 * 8);
                    *(undefined1 *)(puVar14[7] + local_168) =
                         *(undefined1 *)(*(long *)(lVar23 + 0x38) + uVar36);
                    local_168 = local_168 + 1;
                    uVar22 = (ulong)*(ushort *)(lVar23 + 0x5e);
                  }
                  else {
                    *(short *)(puVar14 + 0xc) = *(short *)(puVar14 + 0xc) + -1;
                  }
                  uVar36 = uVar36 + 1;
                } while (uVar36 < uVar22);
              }
            }
            sqlite3DefaultRowEst(puVar14);
            if (param_1[0x27] == 0) {
              estimateIndexWidth(puVar14);
            }
            recomputeColumnsNotIndexed(puVar14);
            if (param_4 != 0) {
              uVar30 = *(ushort *)(puVar14 + 0xc);
              if ((int)*(short *)((long)puVar11 + 0x36) <= (int)(uint)uVar30) {
                uVar7 = *(ushort *)((long)puVar14 + 99);
                *(ushort *)((long)puVar14 + 99) = uVar7 | 0x20;
                if (0 < *(short *)((long)puVar11 + 0x36)) {
                  uVar31 = 0;
                  do {
                    if (uVar31 != (int)*(short *)((long)puVar11 + 0x34)) {
                      if (uVar30 != 0) {
                        uVar22 = 0;
                        while ((uint)*(ushort *)(puVar14[1] + uVar22 * 2) != (uVar31 & 0xffff)) {
                          uVar22 = uVar22 + 1;
                          if (uVar30 == uVar22) goto LAB_0108aee4;
                        }
                        if (((uint)uVar22 >> 0xf & 1) == 0) goto LAB_0108aeac;
                      }
LAB_0108aee4:
                      *(ushort *)((long)puVar14 + 99) = uVar7 & 0xffdf;
                      break;
                    }
LAB_0108aeac:
                    uVar31 = uVar31 + 1;
                  } while (uVar31 != (int)*(short *)((long)puVar11 + 0x36));
                }
              }
            }
            param_5 = local_1a0;
            if ((puVar11 == (undefined8 *)param_1[0x27]) && (lVar23 = puVar11[2], lVar23 != 0)) {
              uVar30 = *(ushort *)((long)puVar14 + 0x5e);
              do {
                if (*(ushort *)(lVar23 + 0x5e) == uVar30) {
                  if (uVar30 != 0) {
                    uVar22 = 0;
LAB_0108b02c:
                    if (*(short *)(*(long *)(lVar23 + 8) + uVar22 * 2) ==
                        *(short *)(puVar14[1] + uVar22 * 2)) {
                      pbVar32 = *(byte **)(*(long *)(lVar23 + 0x40) + uVar22 * 8);
                      pbVar33 = *(byte **)(puVar14[8] + uVar22 * 8);
                      do {
                        bVar5 = *pbVar32;
                        if (bVar5 == *pbVar33) {
                          if (bVar5 == 0) goto code_r0x0108b07c;
                        }
                        else if (sqlite3UpperToLower[bVar5] != sqlite3UpperToLower[*pbVar33]) break;
                        pbVar32 = pbVar32 + 1;
                        pbVar33 = pbVar33 + 1;
                      } while( true );
                    }
                    goto LAB_0108b000;
                  }
                  uVar22 = 0;
LAB_0108b000:
                  if ((uint)uVar22 == (uint)uVar30) {
LAB_0108b088:
                    cVar19 = *(char *)(lVar23 + 0x62);
                    if (cVar19 != *(char *)((long)puVar14 + 0x62)) {
                      if ((cVar19 != '\v') && (*(char *)((long)puVar14 + 0x62) != '\v')) {
                        sqlite3ErrorMsg(param_1,"conflicting ON CONFLICT clauses specified",0);
                        cVar19 = *(char *)(lVar23 + 0x62);
                      }
                      if (cVar19 == '\v') {
                        *(undefined1 *)(lVar23 + 0x62) = *(undefined1 *)((long)puVar14 + 0x62);
                      }
                    }
                    if (param_11 == 2) {
                      *(ushort *)(lVar23 + 99) = *(ushort *)(lVar23 + 99) & 0xfffc | 2;
                    }
                    if (*(byte *)((long)param_1 + 0x10c) < 2) goto LAB_0108b11c;
                    param_8 = 0;
                    puVar14[5] = param_1[0x28];
                    param_1[0x28] = (long)puVar14;
                    goto LAB_0108b240;
                  }
                }
                lVar23 = *(long *)(lVar23 + 0x28);
              } while (lVar23 != 0);
            }
            if (*(byte *)((long)param_1 + 0x10c) < 2) {
              if (*(char *)(lVar34 + 0xc5) != '\0') {
                if (param_4 != 0) {
                  iVar9 = *(int *)(lVar34 + 0xc0);
                  *(int *)(puVar14 + 0xb) = iVar9;
                  for (puVar26 = *(undefined8 **)(puVar14[3] + 0x10); puVar26 != (undefined8 *)0x0;
                      puVar26 = (undefined8 *)puVar26[5]) {
                    if ((puVar26 != puVar14) && (*(int *)(puVar26 + 0xb) == iVar9)) {
                      sqlite3ErrorMsg(param_1,"invalid rootpage");
                      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1ca75,
                                  &DAT_01004379);
                      *(undefined4 *)(param_1 + 3) = 0xb;
                      goto LAB_0108b228;
                    }
                  }
                }
                lVar23 = sqlite3HashInsert(puVar14[6] + 0x20,*puVar14);
                if (lVar23 == 0) {
                  *(uint *)(lVar34 + 0x2c) = *(uint *)(lVar34 + 0x2c) | 1;
                  goto LAB_0108af08;
                }
                sqlite3OomFault(lVar34);
LAB_0108b11c:
                local_168 = 0;
                goto LAB_0108b230;
              }
              if ((param_4 != 0) || ((*(uint *)(puVar11 + 6) >> 7 & 1) == 0)) {
                iVar9 = (int)param_1[7] + 1;
                *(int *)(param_1 + 7) = iVar9;
                plVar27 = (long *)sqlite3GetVdbe();
                if (plVar27 != (long *)0x0) {
                  sqlite3BeginWriteOperation(param_1,1,uVar8);
                  uVar10 = sqlite3VdbeAddOp0(plVar27,0xb3);
                  *(undefined4 *)(puVar14 + 0xb) = uVar10;
                  sqlite3VdbeAddOp3(plVar27,0x91,uVar8,iVar9,2);
                  if (param_7 == 0) {
                    uVar17 = 0;
                  }
                  else {
                    iVar20 = (int)param_1[0x20] + ((int)param_1[0x1f] - (int)*local_180);
                    pcVar16 = "";
                    if (param_6 != 0) {
                      pcVar16 = " UNIQUE";
                    }
                    uVar17 = sqlite3MPrintf(lVar34,"CREATE%s INDEX %.*s",pcVar16,
                                            iVar20 - (uint)(*(char *)(*local_180 + (long)iVar20 + -1
                                                                     ) == ';'));
                  }
                  sqlite3NestedParse(param_1,
                                     "INSERT INTO %Q.sqlite_master VALUES(\'index\',%Q,%Q,#%d,%Q);",
                                     *(undefined8 *)(*(long *)(lVar34 + 0x20) + lVar24 * 0x20),
                                     *puVar14,*puVar11,iVar9,uVar17);
                  sqlite3DbFree(lVar34,uVar17);
                  if (param_4 != 0) {
                    sqlite3RefillIndex(param_1,puVar14,iVar9);
                    sqlite3ChangeCookie(param_1,uVar8);
                    uVar17 = sqlite3MPrintf(lVar34,"name=\'%q\' AND type=\'index\'",*puVar14);
                    sqlite3VdbeAddParseSchemaOp(plVar27,uVar8,uVar17,0);
                    sqlite3VdbeAddOp2(plVar27,0xa4,0,1);
                  }
                  if (*(char *)(*plVar27 + 99) == '\0') {
                    iVar9 = (int)plVar27[0x13] + -1;
                    if (-1 < *(int *)(puVar14 + 0xb)) {
                      iVar9 = *(int *)(puVar14 + 0xb);
                    }
                    puVar29 = (undefined1 *)(plVar27[0x12] + (long)iVar9 * 0x18);
                  }
                  else {
                    puVar29 = &sqlite3VdbeGetOp_dummy;
                  }
                  *(int *)(puVar29 + 8) = (int)plVar27[0x13];
                  goto LAB_0108af08;
                }
                goto LAB_0108b228;
              }
LAB_0108b134:
              param_8 = 0;
              puVar14[5] = puVar11[2];
              puVar11[2] = puVar14;
            }
            else {
LAB_0108af08:
              if ((param_4 == 0) || (*(char *)(lVar34 + 0xc5) != '\0')) goto LAB_0108b134;
              if (*(byte *)((long)param_1 + 0x10c) < 2) {
LAB_0108b228:
                local_168 = 0;
                goto joined_r0x0108aa50;
              }
              param_8 = 0;
              param_1[0x28] = (long)puVar14;
            }
          }
          else {
            s = (c_char *)sqlite3NameFromToken(lVar34);
            if ((s != (c_char *)0x0) &&
               (iVar9 = sqlite3CheckObjectName(param_1,s,"index",*puVar11), iVar9 == 0)) {
              if (1 < *(byte *)((long)param_1 + 0x10c)) goto LAB_0108a8e0;
              if ((*(char *)(lVar34 + 0xc5) == '\0') &&
                 (lVar28 = sqlite3FindTable(lVar34,s,0), lVar28 != 0)) {
                pcVar16 = "there is already a table named %s";
              }
              else {
                lVar28 = sqlite3FindIndex(lVar34,s,*puVar26);
                if (lVar28 == 0) goto LAB_0108a880;
                if (param_10 != 0) {
                  sqlite3CodeVerifySchema(param_1,lVar24);
                  sqlite3ForceNotReadOnly(param_1);
                  goto LAB_0108b23c;
                }
                pcVar16 = "index %s already exists";
              }
              sqlite3ErrorMsg(param_1,pcVar16,s);
            }
LAB_0108b23c:
            param_8 = local_168;
          }
        }
LAB_0108b240:
        plVar27 = puVar11 + 2;
        lVar23 = *plVar27;
        if (lVar23 != 0) {
          if (*(char *)(lVar23 + 0x62) != '\x05') {
            do {
              lVar28 = lVar23;
              lVar23 = *(long *)(lVar28 + 0x28);
              if (lVar23 == 0) goto LAB_0108a584;
            } while (*(char *)(lVar23 + 0x62) != '\x05');
            plVar27 = (long *)(lVar28 + 0x28);
          }
          while ((lVar28 = *(long *)(lVar23 + 0x28), lVar28 != 0 &&
                 (*(char *)(lVar28 + 0x62) != '\x05'))) {
            *plVar27 = lVar28;
            plVar27 = (long *)(lVar28 + 0x28);
            *(long *)(lVar23 + 0x28) = *plVar27;
            *plVar27 = lVar23;
          }
        }
        goto LAB_0108a584;
      }
    }
    else {
      lVar23 = *param_1;
      if ((int)param_3[1] == 0) {
        uVar8 = (uint)*(byte *)(lVar23 + 0xc4);
        local_180 = param_2;
LAB_0108a468:
        if ((((*(char *)(lVar34 + 0xc5) == '\0') &&
             (lVar23 = sqlite3SrcListLookup(param_1,param_4), (int)param_3[1] == 0)) &&
            (lVar23 != 0)) &&
           (*(long *)(lVar23 + 0x60) == *(long *)(*(long *)(lVar34 + 0x20) + 0x38))) {
          uVar8 = 1;
        }
        local_110 = uVar8 == 1;
        puVar11 = (undefined8 *)(*(long *)(*param_1 + 0x20) + (ulong)uVar8 * 0x20);
        local_108 = *puVar11;
        uStack_118 = puVar11[3];
        local_100 = "index";
        pcStack_140 = fixExprCb;
        local_d0 = 0;
        uStack_b8 = 0;
        uStack_c0 = 0;
        local_138 = fixSelectCb;
        pcStack_130 = sqlite3WalkWinDefnDummyCallback;
        local_120 = &local_150;
        uStack_a8 = 0;
        local_b0 = 0;
        uStack_98 = 0;
        uStack_a0 = 0;
        uStack_88 = 0;
        local_90 = 0;
        uStack_78 = 0;
        uStack_80 = 0;
        local_128 = 0;
        local_124 = 0;
        uStack_e8 = 0;
        local_f0 = (c_char *)0x0;
        uStack_d8 = 0;
        uStack_e0 = 0;
        local_150 = param_1;
        local_148 = param_1;
        plStack_f8 = local_180;
        lStack_c8 = param_4;
        sqlite3WalkSelect(&local_148,&local_f0);
        puVar11 = (undefined8 *)sqlite3LocateTableItem(param_1,0,param_4 + 8);
        if (puVar11 != (undefined8 *)0x0) {
          if ((uVar8 != 1) || (*(long *)(*(long *)(lVar34 + 0x20) + 0x38) == puVar11[0xc])) {
            if (-1 < *(char *)(puVar11 + 6)) goto LAB_0108a68c;
            for (lVar23 = puVar11[2]; (lVar23 != 0 && ((*(ushort *)(lVar23 + 99) & 3) != 2));
                lVar23 = *(long *)(lVar23 + 0x28)) {
            }
            goto LAB_0108a6c4;
          }
          uVar17 = *puVar11;
          pcVar16 = "cannot create a TEMP index on non-TEMP table \"%s\"";
          goto LAB_0108a724;
        }
      }
      else if (*(char *)(lVar23 + 0xc5) == '\0') {
        uVar8 = sqlite3FindDb(lVar23);
        local_180 = param_3;
        if (-1 < (int)uVar8) goto LAB_0108a468;
        sqlite3ErrorMsg(param_1,"unknown database %T",param_2);
      }
      else {
        sqlite3ErrorMsg(param_1,"corrupt database");
      }
    }
  }
LAB_0108a580:
  s = (c_char *)0x0;
LAB_0108a584:
  if (param_8 != 0) {
    sqlite3ExprDeleteNN(lVar34,param_8);
  }
  if (param_5 != (uint *)0x0) {
    exprListDeleteNN(lVar34,param_5);
  }
  sqlite3SrcListDelete(lVar34,param_4);
  if (s == (c_char *)0x0) {
    return;
  }
  if (lVar34 != 0) {
    if (*(long *)(lVar34 + 0x2f8) != 0) {
      measureAllocationSize(lVar34,s);
      return;
    }
    if (s < *(c_char **)(lVar34 + 0x1e8)) {
      if (*(c_char **)(lVar34 + 0x1d8) <= s) {
        *(undefined8 *)s = *(undefined8 *)(lVar34 + 0x1d0);
        *(c_char **)(lVar34 + 0x1d0) = s;
        return;
      }
      if (*(c_char **)(lVar34 + 0x1e0) <= s) {
        *(undefined8 *)s = *(undefined8 *)(lVar34 + 0x1c0);
        *(c_char **)(lVar34 + 0x1c0) = s;
        return;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar9 = (*DAT_01118580)(s);
    sqlite3Stat = sqlite3Stat - iVar9;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(s);
  return;
code_r0x0108b07c:
  uVar22 = uVar22 + 1;
  if (uVar22 == uVar30) goto LAB_0108b088;
  goto LAB_0108b02c;
}

