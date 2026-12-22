
void sqlite3EndTable(long *param_1,long *param_2,long *param_3,uint param_4,long param_5)

{
  byte *pbVar1;
  byte bVar2;
  byte bVar3;
  short sVar4;
  undefined8 *puVar5;
  int *piVar6;
  code *pcVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined2 uVar10;
  int iVar11;
  undefined8 uVar12;
  size_t sVar13;
  long lVar14;
  undefined1 *puVar15;
  long *plVar16;
  long lVar17;
  long lVar18;
  short *psVar19;
  long lVar20;
  char cVar21;
  int iVar22;
  ulong uVar23;
  int iVar24;
  uint uVar25;
  long *plVar26;
  short *psVar27;
  uint uVar28;
  long lVar29;
  char *pcVar30;
  ushort uVar31;
  undefined8 *puVar32;
  char *pcVar33;
  int iVar34;
  uint uVar35;
  undefined8 *puVar36;
  long lVar37;
  undefined *puVar38;
  long in_FS_OFFSET;
  bool bVar39;
  ulong extraout_XMM0_Qa;
  undefined8 extraout_XMM0_Qb;
  undefined1 auVar40 [16];
  long *local_b0;
  char *local_a8;
  char *local_a0;
  undefined8 local_68;
  ulong local_60;
  undefined4 local_58;
  undefined8 local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((param_3 != (long *)0x0 || param_5 != 0) &&
     (puVar5 = (undefined8 *)param_1[0x27], puVar5 != (undefined8 *)0x0)) {
    lVar18 = *param_1;
    if (param_5 == 0) {
      iVar24 = sqlite3ShadowTableName(lVar18,*puVar5);
      cVar21 = *(char *)(lVar18 + 0xc5);
      if (iVar24 != 0) {
        *(uint *)(puVar5 + 6) = *(uint *)(puVar5 + 6) | 0x1000;
      }
      if (cVar21 != '\0') {
        iVar24 = *(int *)(lVar18 + 0xc0);
        if (*(char *)((long)puVar5 + 0x3f) == '\0') {
          *(int *)(puVar5 + 5) = iVar24;
          if (iVar24 == 1) {
            *(uint *)(puVar5 + 6) = *(uint *)(puVar5 + 6) | 1;
          }
        }
        else {
          if (iVar24 != 0) goto LAB_004a9f60;
          *(undefined4 *)(puVar5 + 5) = 0;
        }
      }
    }
    else if (*(char *)(lVar18 + 0xc5) != '\0') {
LAB_004a9f60:
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        pcVar30 = "";
        goto LAB_004a9f7e;
      }
      goto LAB_004ab318;
    }
    if ((param_4 & 0x10000) != 0) {
      sVar4 = *(short *)((long)puVar5 + 0x36);
      *(uint *)(puVar5 + 6) = *(uint *)(puVar5 + 6) | 0x10000;
      if (0 < sVar4) {
        puVar36 = (undefined8 *)puVar5[1];
        iVar24 = 0;
        do {
          bVar2 = *(byte *)(puVar36 + 1);
          if (bVar2 < 0x10) {
            uVar12 = *puVar5;
            if ((*(byte *)((long)puVar36 + 0xe) & 4) == 0) {
              if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
                sqlite3ErrorMsg(param_1,"missing datatype for %s.%s",uVar12,*puVar36);
                return;
              }
            }
            else {
              pcVar30 = (char *)*puVar36;
              sVar13 = strlen(pcVar30);
              if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
                sqlite3ErrorMsg(param_1,"unknown datatype for %s.%s: \"%s\"",uVar12,pcVar30,
                                pcVar30 + sVar13 + 1);
                return;
              }
            }
            goto LAB_004ab318;
          }
          if ((bVar2 & 0xf0) == 0x10) {
            *(undefined1 *)((long)puVar36 + 9) = 0x41;
          }
          if ((((*(byte *)((long)puVar36 + 0xe) & 1) != 0) &&
              (*(short *)((long)puVar5 + 0x34) != iVar24)) && ((bVar2 & 0xf) == 0)) {
            *(byte *)(puVar36 + 1) = *(byte *)(puVar36 + 1) & 0xf0 | 2;
            *(uint *)(puVar5 + 6) = *(uint *)(puVar5 + 6) | 0x800;
          }
          iVar24 = iVar24 + 1;
          puVar36 = puVar36 + 2;
        } while (iVar24 != sVar4);
      }
    }
    if ((param_4 & 0x80) != 0) {
      uVar25 = *(uint *)(puVar5 + 6);
      if ((uVar25 & 8) != 0) {
        if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) goto LAB_004ab318;
        pcVar30 = "AUTOINCREMENT not allowed on WITHOUT ROWID tables";
        goto LAB_004a9f7e;
      }
      if ((uVar25 & 4) == 0) {
        if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
          sqlite3ErrorMsg(param_1,"PRIMARY KEY missing on table %s",*puVar5);
          return;
        }
        goto LAB_004ab318;
      }
      lVar37 = *param_1;
      plVar16 = (long *)param_1[2];
      bVar2 = *(byte *)(lVar37 + 0xc6);
      *(uint *)(puVar5 + 6) = uVar25 | 0x280;
      if ((bVar2 & 2) == 0) {
        sVar4 = *(short *)((long)puVar5 + 0x36);
        if (0 < sVar4) {
          lVar14 = puVar5[1] + 0x10;
          lVar29 = lVar14;
          lVar20 = puVar5[1];
          while( true ) {
            lVar17 = lVar29;
            if (((*(byte *)(lVar20 + 0xe) & 1) != 0) && ((*(byte *)(lVar20 + 8) & 0xf) == 0)) {
              *(byte *)(lVar20 + 8) = *(byte *)(lVar20 + 8) & 0xf0 | 2;
            }
            if ((ulong)((int)sVar4 - 1) * 0x10 + lVar14 == lVar17) break;
            lVar29 = lVar17 + 0x10;
            lVar20 = lVar17;
          }
        }
        *(uint *)(puVar5 + 6) = uVar25 | 0xa80;
      }
      iVar24 = (int)param_1[0x16];
      if (iVar24 != 0) {
        if (iVar24 < 0) {
          iVar24 = (int)plVar16[0x13] + -1;
        }
        puVar15 = &dummy_68;
        if (*(char *)(*plVar16 + 99) == '\0') {
          puVar15 = (undefined1 *)(plVar16[0x12] + (long)iVar24 * 0x18);
        }
        *(undefined4 *)(puVar15 + 0xc) = 2;
      }
      if (*(short *)((long)puVar5 + 0x34) < 0) {
        lVar14 = puVar5[2];
        if (lVar14 == 0) {
sqlite3EndTable_cold:
                    /* WARNING: Does not return */
          pcVar7 = (code *)invalidInstructionException();
          (*pcVar7)();
        }
        lVar29 = lVar14;
LAB_004aaaad:
        if ((*(byte *)(lVar29 + 99) & 3) != 2) goto LAB_004aaaa0;
        if (*(ushort *)(lVar29 + 0x5e) < 2) {
          uVar25 = 1;
          uVar31 = 1;
        }
        else {
          uVar25 = 1;
          uVar23 = 1;
          do {
            iVar24 = isDupColumn(lVar29,uVar25,lVar29,uVar23 & 0xffffffff);
            if (iVar24 == 0) {
              lVar14 = (long)(int)uVar25;
              uVar25 = uVar25 + 1;
              *(undefined8 *)(*(long *)(lVar29 + 0x40) + lVar14 * 8) =
                   *(undefined8 *)(*(long *)(lVar29 + 0x40) + uVar23 * 8);
              *(undefined1 *)(*(long *)(lVar29 + 0x38) + lVar14) =
                   *(undefined1 *)(*(long *)(lVar29 + 0x38) + uVar23);
              *(undefined2 *)(*(long *)(lVar29 + 8) + lVar14 * 2) =
                   *(undefined2 *)(*(long *)(lVar29 + 8) + uVar23 * 2);
            }
            else {
              *(short *)(lVar29 + 0x60) = *(short *)(lVar29 + 0x60) + -1;
            }
            uVar23 = uVar23 + 1;
          } while ((int)uVar23 < (int)(uint)*(ushort *)(lVar29 + 0x5e));
          uVar31 = (ushort)uVar25;
          uVar25 = uVar25 & 0xffff;
          bVar2 = *(byte *)(lVar37 + 0xc6);
          lVar14 = puVar5[2];
        }
        *(ushort *)(lVar29 + 0x5e) = uVar31;
        goto LAB_004aada8;
      }
      local_68 = *(char **)((long)*(short *)((long)puVar5 + 0x34) * 0x10 + puVar5[1]);
      if (local_68 == (char *)0x0) {
        uVar25 = 0;
      }
      else {
        sVar13 = strlen(local_68);
        uVar25 = (uint)sVar13 & 0x3fffffff;
      }
      local_60 = CONCAT44(local_60._4_4_,uVar25);
      uVar12 = sqlite3ExprAlloc(lVar37,0x3b,&local_68,0);
      lVar14 = sqlite3ExprListAppendNew(*param_1,uVar12);
      if (lVar14 != 0) {
        if ((1 < *(byte *)((long)param_1 + 0x10c)) &&
           (plVar26 = (long *)param_1[0x31], plVar26 != (long *)0x0)) {
          do {
            if ((long)puVar5 + 0x34 == *plVar26) {
              *plVar26 = *(long *)(lVar14 + 8);
              break;
            }
            plVar26 = (long *)plVar26[3];
          } while (plVar26 != (long *)0x0);
        }
        *(undefined1 *)(lVar14 + 0x18) = *(undefined1 *)((long)param_1 + 0x10a);
        *(undefined2 *)((long)puVar5 + 0x34) = 0xffff;
        sqlite3CreateIndex(param_1,0,0,0,lVar14,*(undefined1 *)((long)puVar5 + 0x3e),0,0,0,0,2);
        if ((*(char *)(lVar37 + 99) == '\0') && ((int)param_1[6] == 0)) {
          lVar14 = puVar5[2];
          for (lVar29 = lVar14; (lVar29 != 0 && ((*(byte *)(lVar29 + 99) & 3) != 2));
              lVar29 = *(long *)(lVar29 + 0x28)) {
          }
          bVar2 = *(byte *)(lVar37 + 0xc6);
          uVar31 = *(ushort *)(lVar29 + 0x5e);
          uVar25 = (uint)uVar31;
LAB_004aada8:
          bVar3 = *(byte *)(lVar29 + 99);
          *(byte *)(lVar29 + 99) = bVar3 | 0x20;
          if ((bVar2 & 2) == 0) {
            *(byte *)(lVar29 + 99) = bVar3 | 0x28;
          }
          *(ushort *)(lVar29 + 0x60) = uVar31;
          if (plVar16 != (long *)0x0) {
            iVar24 = *(int *)(lVar29 + 0x58);
            if (iVar24 != 0) {
              if (iVar24 < 0) {
                iVar24 = (int)plVar16[0x13] + -1;
              }
              puVar15 = &dummy_68;
              if (*(char *)(*plVar16 + 99) == '\0') {
                puVar15 = (undefined1 *)(plVar16[0x12] + (long)iVar24 * 0x18);
              }
              *puVar15 = 0xb;
            }
          }
          *(undefined4 *)(lVar29 + 0x58) = *(undefined4 *)(puVar5 + 5);
          if (lVar14 != 0) {
            do {
              if ((*(byte *)(lVar14 + 99) & 3) != 2) {
                uVar31 = *(ushort *)(lVar14 + 0x5e);
                if (uVar25 != 0) {
                  iVar24 = 0;
                  uVar35 = 0;
                  do {
                    iVar22 = isDupColumn(lVar14,uVar31,lVar29,uVar35);
                    iVar24 = iVar24 + (uint)(iVar22 == 0);
                    uVar35 = uVar35 + 1;
                  } while (uVar35 != uVar25);
                  if (iVar24 != 0) {
                    iVar24 = resizeIndexObject(lVar37,lVar14,(uint)uVar31 + iVar24);
                    if (iVar24 == 0) {
                      uVar28 = (uint)*(ushort *)(lVar14 + 0x5e);
                      uVar23 = 0;
                      uVar35 = uVar28;
                      while( true ) {
                        iVar24 = isDupColumn(lVar14,uVar35,lVar29,uVar23 & 0xffffffff);
                        if (iVar24 == 0) {
                          *(undefined2 *)(*(long *)(lVar14 + 8) + (long)(int)uVar28 * 2) =
                               *(undefined2 *)(*(long *)(lVar29 + 8) + uVar23 * 2);
                          *(undefined8 *)(*(long *)(lVar14 + 0x40) + (long)(int)uVar28 * 8) =
                               *(undefined8 *)(*(long *)(lVar29 + 0x40) + uVar23 * 8);
                          if (*(char *)(*(long *)(lVar29 + 0x38) + uVar23) != '\0') {
                            *(byte *)(lVar14 + 100) = *(byte *)(lVar14 + 100) | 2;
                          }
                          uVar28 = uVar28 + 1;
                        }
                        uVar23 = uVar23 + 1;
                        if ((long)(int)uVar25 == uVar23) break;
                        uVar35 = (uint)*(ushort *)(lVar14 + 0x5e);
                      }
                      goto LAB_004aae72;
                    }
                    goto LAB_004aa21b;
                  }
                }
                *(ushort *)(lVar14 + 0x60) = uVar31;
              }
LAB_004aae72:
              lVar14 = *(long *)(lVar14 + 0x28);
            } while (lVar14 != 0);
          }
          uVar35 = uVar25;
          if (0 < *(short *)((long)puVar5 + 0x36)) {
            lVar14 = 0;
            iVar24 = 0;
            do {
              psVar19 = *(short **)(lVar29 + 8);
              do {
                if (psVar19 == *(short **)(lVar29 + 8) + (int)uVar25) {
                  iVar24 = iVar24 + (uint)((*(ushort *)(lVar14 * 0x10 + puVar5[1] + 0xe) & 0x20) ==
                                          0);
                  break;
                }
                sVar4 = *psVar19;
                psVar19 = psVar19 + 1;
              } while ((int)sVar4 != (int)lVar14);
              lVar14 = lVar14 + 1;
            } while ((int)lVar14 < (int)*(short *)((long)puVar5 + 0x36));
            uVar35 = iVar24 + uVar25;
          }
          iVar24 = resizeIndexObject(lVar37,lVar29,uVar35);
          if (iVar24 == 0) {
            if (0 < *(short *)((long)puVar5 + 0x36)) {
              psVar19 = *(short **)(lVar29 + 8);
              lVar37 = 0;
              do {
                psVar27 = psVar19;
                uVar35 = uVar25;
                do {
                  if ((int)uVar35 < 1) {
                    if ((*(byte *)(lVar37 * 0x10 + puVar5[1] + 0xe) & 0x20) == 0) {
                      lVar14 = *(long *)(lVar29 + 0x40);
                      lVar20 = (long)(int)uVar25;
                      uVar25 = uVar25 + 1;
                      psVar19[lVar20] = (short)lVar37;
                      *(char **)(lVar14 + lVar20 * 8) = "BINARY";
                    }
                    break;
                  }
                  sVar4 = *psVar27;
                  psVar27 = psVar27 + 1;
                  uVar35 = uVar35 - 1;
                } while ((int)sVar4 != (int)lVar37);
                lVar37 = lVar37 + 1;
              } while ((int)lVar37 < (int)*(short *)((long)puVar5 + 0x36));
            }
            recomputeColumnsNotIndexed(lVar29);
          }
          goto LAB_004aa21b;
        }
      }
      *(uint *)(puVar5 + 6) = *(uint *)(puVar5 + 6) & 0xffffff7f;
    }
LAB_004aa21b:
    lVar37 = puVar5[0xc];
    if (lVar37 == 0) {
      iVar24 = -0x8000;
    }
    else if (lVar37 == *(long *)(*(long *)(lVar18 + 0x20) + 0x18)) {
      iVar24 = 0;
    }
    else {
      iVar24 = 0;
      plVar16 = (long *)(*(long *)(lVar18 + 0x20) + 0x38);
      do {
        iVar24 = iVar24 + 1;
        lVar14 = *plVar16;
        plVar16 = plVar16 + 4;
      } while (lVar37 != lVar14);
    }
    if ((puVar5[4] != 0) && (sqlite3ResolveSelfReference(param_1,puVar5,4,0), (int)param_1[6] != 0))
    {
      if (puVar5[4] != 0) {
        exprListDeleteNN(lVar18);
      }
      puVar5[4] = 0;
    }
    uVar25 = (uint)*(short *)((long)puVar5 + 0x36);
    if ((*(byte *)(puVar5 + 6) & 0x60) != 0) {
      iVar22 = 0;
      if (0 < *(short *)((long)puVar5 + 0x36)) {
        lVar37 = 0;
        do {
          while( true ) {
            lVar29 = lVar37 * 0x10;
            lVar14 = puVar5[1] + lVar29;
            if ((*(byte *)(lVar14 + 0xe) & 0x60) != 0) break;
            iVar22 = iVar22 + 1;
LAB_004aa304:
            uVar25 = (uint)*(short *)((long)puVar5 + 0x36);
            lVar37 = lVar37 + 1;
            if ((int)uVar25 <= (int)lVar37) goto LAB_004aa3f0;
          }
          uVar31 = *(ushort *)(lVar14 + 0xc);
          if ((uVar31 == 0) || (*(char *)((long)puVar5 + 0x3f) != '\0')) {
LAB_004aab40:
            uVar12 = 0;
          }
          else {
            piVar6 = (int *)puVar5[10];
            uVar12 = 0;
            if (piVar6 != (int *)0x0) {
              if (*piVar6 < (int)(uint)uVar31) goto LAB_004aab40;
              uVar12 = *(undefined8 *)(piVar6 + (long)(int)(uVar31 - 1) * 6 + 2);
            }
          }
          iVar11 = sqlite3ResolveSelfReference(param_1,puVar5,8,uVar12,0);
          if (iVar11 == 0) goto LAB_004aa304;
          puVar15 = (undefined1 *)sqlite3DbMallocRawNN(lVar18,0x48);
          if (puVar15 != (undefined1 *)0x0) {
            *puVar15 = 0x78;
            *(undefined1 (*) [16])(puVar15 + 0x31) = (undefined1  [16])0x0;
            *(undefined1 (*) [16])(puVar15 + 0x21) = (undefined1  [16])0x0;
            *(undefined8 *)(puVar15 + 0x40) = 0;
            *(undefined2 *)(puVar15 + 0x32) = 0xffff;
            *(undefined4 *)(puVar15 + 0x28) = 1;
            *(undefined1 (*) [16])(puVar15 + 1) = (undefined1  [16])0x0;
            *(undefined1 (*) [16])(puVar15 + 0x11) = (undefined1  [16])0x0;
          }
          lVar37 = lVar37 + 1;
          sqlite3ColumnSetExpr(param_1,puVar5,puVar5[1] + lVar29);
          uVar25 = (uint)*(short *)((long)puVar5 + 0x36);
        } while ((int)lVar37 < (int)uVar25);
LAB_004aa3f0:
        if (iVar22 != 0) goto LAB_004aa401;
      }
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        pcVar30 = "must have at least one non-generated column";
LAB_004a9f7e:
        sqlite3ErrorMsg(param_1,pcVar30);
        return;
      }
      goto LAB_004ab318;
    }
LAB_004aa401:
    if ((int)uVar25 < 1) {
      iVar22 = 0;
    }
    else {
      lVar37 = puVar5[1];
      iVar22 = 0;
      lVar14 = (ulong)uVar25 * 0x10 + lVar37;
      do {
        pbVar1 = (byte *)(lVar37 + 10);
        lVar37 = lVar37 + 0x10;
        iVar22 = iVar22 + (uint)*pbVar1;
      } while (lVar14 != lVar37);
    }
    uVar10 = sqlite3LogEst(((iVar22 + 1) - (uint)(*(ushort *)((long)puVar5 + 0x34) < 0x8000)) * 4);
    lVar37 = puVar5[2];
    *(undefined2 *)((long)puVar5 + 0x3c) = uVar10;
    for (; lVar37 != 0; lVar37 = *(long *)(lVar37 + 0x28)) {
      estimateIndexWidth(lVar37);
    }
    if (*(char *)(lVar18 + 0xc5) == '\0') {
      local_b0 = (long *)param_1[2];
      if (local_b0 == (long *)0x0) {
        if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
          *(undefined1 *)((long)param_1 + 0x23) = 1;
        }
        local_b0 = (long *)sqlite3VdbeCreate(param_1);
        if (local_b0 == (long *)0x0) goto LAB_004aa0b0;
      }
      sqlite3VdbeAddOp3(local_b0,0x78,0,0,0);
      if (*(char *)((long)puVar5 + 0x3f) == '\0') {
        pcVar30 = "TABLE";
        local_a0 = "table";
      }
      else {
        pcVar30 = "VIEW";
        local_a0 = "view";
      }
      if (param_5 == 0) {
        plVar16 = param_1 + 0x1f;
        if (param_4 == 0) {
          plVar16 = param_3;
        }
        uVar23 = *plVar16 - param_1[0x1d];
        if (*(char *)*plVar16 != ';') {
          uVar23 = (ulong)(uint)((int)uVar23 + (int)plVar16[1]);
        }
        pcVar30 = (char *)sqlite3MPrintf(lVar18,"CREATE %s %.*s",pcVar30,uVar23);
      }
      else {
        iVar11 = (int)param_1[7];
        iVar22 = iVar11 + 1;
        *(int *)(param_1 + 7) = iVar11 + 3;
        plVar16 = (long *)param_1[0x14];
        if ((long *)param_1[0x14] == (long *)0x0) {
          plVar16 = param_1;
        }
        *(undefined1 *)((long)plVar16 + 0x21) = 1;
        sqlite3VdbeAddOp3(local_b0,0x65,1,*(undefined4 *)((long)param_1 + 0x7c),iVar24);
        iVar34 = (int)local_b0[0x13];
        if (0 < iVar34) {
          *(undefined2 *)(local_b0[0x12] + ((long)iVar34 * 3 + -3) * 8 + 2) = 0x10;
        }
        *(undefined4 *)((long)param_1 + 0x34) = 2;
        sqlite3VdbeAddOp3(local_b0,0xd,iVar22,0,iVar34 + 1);
        if (((int)param_1[6] != 0) ||
           (lVar37 = sqlite3ResultSetOfSelect(param_1,param_5,0x41), lVar37 == 0))
        goto LAB_004aa0b0;
        uVar12 = *(undefined8 *)(lVar37 + 8);
        auVar40._8_8_ = extraout_XMM0_Qb;
        auVar40._0_8_ = extraout_XMM0_Qa & 0xffffffffffff0000 | (ulong)*(ushort *)(lVar37 + 0x36);
        auVar40 = pshuflw(auVar40,auVar40,0);
        *(int *)((long)puVar5 + 0x36) = auVar40._0_4_;
        puVar5[1] = uVar12;
        *(undefined2 *)(lVar37 + 0x36) = 0;
        *(undefined8 *)(lVar37 + 8) = 0;
        if (*(long *)(lVar18 + 0x2f8) == 0) {
          piVar6 = (int *)(lVar37 + 0x2c);
          *piVar6 = *piVar6 + -1;
          if (*piVar6 == 0) goto LAB_004aa5c4;
        }
        else {
LAB_004aa5c4:
          deleteTable(lVar18,lVar37);
        }
        local_68 = (char *)CONCAT71(local_68._1_7_,0xd);
        local_50 = 0;
        local_68 = (char *)CONCAT44(iVar22,(int)local_68);
        local_60 = 0;
        local_58 = 0;
        sqlite3Select(param_1,param_5);
        uVar9 = local_58;
        if ((int)param_1[6] != 0) goto LAB_004aa0b0;
        uVar8 = local_68._4_4_;
        uVar23 = local_60 >> 0x20;
        sqlite3VdbeAddOp3(local_b0,0x43,iVar22,0,0);
        lVar37 = local_b0[3];
        *(undefined1 *)(lVar37 + 0x1f) = 0;
        iVar22 = (int)local_b0[0x13];
        lVar14 = *local_b0;
        *(undefined4 *)(lVar37 + 0x28) = 0;
        if (iVar34 < 0) {
          iVar34 = iVar22 + -1;
        }
        puVar15 = &dummy_68;
        if (*(char *)(lVar14 + 99) == '\0') {
          puVar15 = (undefined1 *)(local_b0[0x12] + (long)iVar34 * 0x18);
        }
        *(int *)(puVar15 + 8) = iVar22;
        if (iVar22 < *(int *)((long)local_b0 + 0x9c)) {
          *(int *)(local_b0 + 0x13) = iVar22 + 1;
          lVar14 = (long)iVar22;
          lVar37 = local_b0[0x12];
          *(undefined8 *)(lVar37 + 8 + lVar14 * 0x18) = 0;
          *(undefined4 *)(lVar37 + 4 + lVar14 * 0x18) = uVar8;
          *(undefined8 *)(lVar37 + 0x10 + lVar14 * 0x18) = 0;
          *(undefined4 *)(lVar37 + lVar14 * 0x18) = 0xe;
        }
        else {
          iVar22 = growOp3(local_b0,0xe,uVar8,0,0);
        }
        sqlite3VdbeAddOp3(local_b0,0x5f,uVar23,uVar9,iVar11 + 2);
        sqlite3TableAffinity(local_b0,puVar5,0);
        sqlite3VdbeAddOp3(local_b0,0x7d,1,iVar11 + 3,0);
        sqlite3VdbeAddOp3(local_b0,0x7e,1,iVar11 + 2);
        sqlite3VdbeGoto_isra_0(local_b0,iVar22);
        if (iVar22 < 0) {
          iVar22 = (int)local_b0[0x13] + -1;
        }
        puVar15 = &dummy_68;
        if (*(char *)(*local_b0 + 99) == '\0') {
          puVar15 = (undefined1 *)(local_b0[0x12] + (long)iVar22 * 0x18);
        }
        *(int *)(puVar15 + 8) = (int)local_b0[0x13];
        sqlite3VdbeAddOp3(local_b0,0x78,1,0);
        uVar25 = (uint)*(short *)((long)puVar5 + 0x36);
        if ((int)uVar25 < 1) {
          pcVar30 = (char *)*puVar5;
          iVar22 = 0;
          cVar21 = *pcVar30;
          if (cVar21 != '\0') goto LAB_004aa838;
          iVar22 = 2;
          puVar38 = &DAT_004b83ba;
          local_a8 = ",";
          pcVar33 = "";
        }
        else {
          puVar36 = (undefined8 *)puVar5[1];
          iVar22 = 0;
          puVar32 = puVar36 + (ulong)uVar25 * 2;
          do {
            pcVar30 = (char *)*puVar36;
            cVar21 = *pcVar30;
            if (cVar21 == '\0') {
              iVar11 = 7;
            }
            else {
              iVar34 = 0;
              do {
                bVar39 = cVar21 == '\"';
                cVar21 = pcVar30[1];
                pcVar30 = pcVar30 + 1;
                iVar11 = (uint)bVar39 + iVar34;
                iVar34 = iVar11 + 1;
              } while (cVar21 != '\0');
              iVar11 = iVar11 + 8;
            }
            puVar36 = puVar36 + 2;
            iVar22 = iVar22 + iVar11;
          } while (puVar36 != puVar32);
          pcVar30 = (char *)*puVar5;
          cVar21 = *pcVar30;
          if (cVar21 == '\0') {
            iVar11 = 2;
          }
          else {
LAB_004aa838:
            iVar34 = 0;
            do {
              bVar39 = cVar21 == '\"';
              cVar21 = pcVar30[1];
              pcVar30 = pcVar30 + 1;
              iVar11 = (uint)bVar39 + iVar34;
              iVar34 = iVar11 + 1;
            } while (cVar21 != '\0');
            iVar11 = iVar11 + 3;
          }
          iVar22 = iVar22 + iVar11;
          if (iVar22 < 0x32) {
            puVar38 = &DAT_004b83ba;
            local_a8 = ",";
            pcVar33 = "";
          }
          else {
            puVar38 = &DAT_004b83b9;
            local_a8 = ",\n  ";
            pcVar33 = "\n  ";
          }
        }
        iVar22 = iVar22 + 0x23 + uVar25 * 6;
        pcVar30 = (char *)sqlite3Malloc((long)iVar22);
        if (pcVar30 == (char *)0x0) {
          sqlite3OomFault(lVar18);
        }
        else {
          sqlite3_snprintf(iVar22,pcVar30,"CREATE TABLE ");
          sVar13 = strlen(pcVar30);
          local_68 = (char *)(CONCAT44(local_68._4_4_,(int)sVar13) & 0xffffffff3fffffff);
          identPut(pcVar30,&local_68,*puVar5);
          pcVar30[(int)local_68] = '(';
          iVar11 = (int)local_68 + 1;
          if (0 < *(short *)((long)puVar5 + 0x36)) {
            puVar36 = (undefined8 *)puVar5[1];
            iVar34 = 0;
            while( true ) {
              sqlite3_snprintf(iVar22 - iVar11,pcVar30 + iVar11,pcVar33);
              sVar13 = strlen(pcVar30 + iVar11);
              local_68 = (char *)CONCAT44(local_68._4_4_,((uint)sVar13 & 0x3fffffff) + iVar11);
              identPut(pcVar30,&local_68,*puVar36);
              pcVar33 = (&azType_56)[*(char *)((long)puVar36 + 9) + -0x41];
              if (pcVar33 == (char *)0x0) {
                uVar25 = 0;
                uVar23 = 0;
              }
              else {
                sVar13 = strlen(pcVar33);
                uVar23 = (ulong)((uint)sVar13 & 0x3fffffff);
                uVar25 = (uint)sVar13 & 0x3fffffff;
              }
              iVar11 = (int)local_68;
              iVar34 = iVar34 + 1;
              puVar36 = puVar36 + 2;
              memcpy(pcVar30 + (int)local_68,pcVar33,uVar23);
              iVar11 = uVar25 + iVar11;
              if (*(short *)((long)puVar5 + 0x36) <= iVar34) break;
              pcVar33 = local_a8;
            }
          }
          sqlite3_snprintf(iVar22 - iVar11,pcVar30 + iVar11,&DAT_004b7643,puVar38);
        }
      }
      sqlite3NestedParse(param_1,
                         "UPDATE %Q.sqlite_master SET type=\'%s\', name=%Q, tbl_name=%Q, rootpage=#%d, sql=%Q WHERE rowid=#%d"
                         ,*(undefined8 *)(*(long *)(lVar18 + 0x20) + (long)iVar24 * 0x20),local_a0,
                         *puVar5,*puVar5,*(undefined4 *)((long)param_1 + 0x7c),pcVar30,
                         (int)param_1[0xf]);
      if (pcVar30 != (char *)0x0) {
        sqlite3DbFreeNN(lVar18,pcVar30);
      }
      sqlite3ChangeCookie_isra_0(*param_1,param_1[2],iVar24);
      if ((((*(byte *)(puVar5 + 6) & 8) != 0) && (*(char *)((long)param_1 + 0x10c) == '\0')) &&
         (puVar36 = (undefined8 *)((long)iVar24 * 0x20 + *(long *)(lVar18 + 0x20)),
         *(long *)(puVar36[3] + 0x68) == 0)) {
        sqlite3NestedParse(param_1,"CREATE TABLE %Q.sqlite_sequence(name,seq)",*puVar36);
      }
      uVar12 = sqlite3MPrintf(lVar18,"tbl_name=\'%q\' AND type!=\'trigger\'",*puVar5);
      sqlite3VdbeAddParseSchemaOp(local_b0,iVar24,uVar12,0);
      if (*(char *)(lVar18 + 0xc5) != '\0') goto LAB_004aab50;
    }
    else {
LAB_004aab50:
      lVar37 = sqlite3HashInsert(puVar5[0xc] + 8,*puVar5,puVar5);
      if (lVar37 != 0) {
        if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
          sqlite3OomFault(lVar18);
          return;
        }
        goto LAB_004ab318;
      }
      pcVar30 = (char *)*puVar5;
      param_1[0x27] = 0;
      *(uint *)(lVar18 + 0x2c) = *(uint *)(lVar18 + 0x2c) | 1;
      iVar24 = strcmp(pcVar30,"sqlite_sequence");
      if (iVar24 == 0) {
        *(undefined8 **)(puVar5[0xc] + 0x68) = puVar5;
      }
    }
    if ((param_5 == 0) && (*(char *)((long)puVar5 + 0x3f) == '\0')) {
      lVar18 = *param_2;
      if (lVar18 == 0) {
        lVar18 = *param_3;
      }
      *(int *)(puVar5 + 8) = ((int)lVar18 - (int)param_1[0x1d]) + 0xd;
    }
  }
LAB_004aa0b0:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_004ab318:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
LAB_004aaaa0:
  lVar29 = *(long *)(lVar29 + 0x28);
  if (lVar29 == 0) goto sqlite3EndTable_cold;
  goto LAB_004aaaad;
}

