
void sqlite3BeginTrigger(long *param_1,undefined8 *param_2,long param_3,int param_4,
                        undefined1 param_5,long param_6,long param_7,long param_8,int param_9,
                        int param_10)

{
  char cVar1;
  long lVar2;
  byte *pbVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  int iVar6;
  uint uVar7;
  long lVar8;
  long lVar9;
  long *plVar10;
  long *plVar11;
  undefined8 *puVar12;
  undefined8 *puVar13;
  long lVar14;
  char *pcVar15;
  byte *pbVar16;
  int iVar17;
  undefined8 uVar18;
  long in_FS_OFFSET;
  byte bVar19;
  int local_16c;
  undefined8 *local_130;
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
  undefined8 *local_d0;
  undefined8 local_c8 [5];
  long local_a0;
  long local_40;
  
  bVar19 = 0;
  lVar2 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_9 == 0) {
    iVar17 = sqlite3TwoPartName();
    if (iVar17 != -1) goto LAB_00493cdd;
  }
  else if (*(int *)(param_3 + 8) == 0) {
    iVar17 = 1;
    local_130 = param_2;
LAB_00493cdd:
    if ((param_7 != 0) && (*(char *)(lVar2 + 99) == '\0')) {
      if ((*(char *)(lVar2 + 0xc5) != '\0') && (iVar17 != 1)) {
        if (*(long *)(param_7 + 0x10) != 0) {
          sqlite3DbFreeNN(lVar2);
        }
        *(undefined8 *)(param_7 + 0x10) = 0;
      }
      lVar8 = sqlite3SrcListLookup(param_1,param_7);
      if ((((*(char *)(lVar2 + 0xc5) == '\0') && (*(int *)(param_3 + 8) == 0)) && (lVar8 != 0)) &&
         (*(long *)(lVar8 + 0x60) == *(long *)(*(long *)(lVar2 + 0x20) + 0x38))) {
        iVar17 = 1;
      }
      if (*(char *)(lVar2 + 99) == '\0') {
        lVar8 = (long)iVar17 * 0x20;
        puVar13 = (undefined8 *)(lVar8 + *(long *)(*param_1 + 0x20));
        local_e8 = iVar17 == 1;
        local_f0 = puVar13[3];
        local_e0 = *puVar13;
        local_d8 = "trigger";
        local_d0 = local_130;
        local_108 = sqlite3WalkWinDefnDummyCallback;
        local_f8 = &local_128;
        local_fc = 0;
        puVar13 = local_c8;
        for (lVar14 = 0x10; lVar14 != 0; lVar14 = lVar14 + -1) {
          *puVar13 = 0;
          puVar13 = puVar13 + (ulong)bVar19 * -2 + 1;
        }
        local_118 = fixExprCb;
        pcStack_110 = fixSelectCb;
        local_100 = 0;
        local_a0 = param_7;
        local_128 = param_1;
        plStack_120 = param_1;
        iVar6 = sqlite3WalkSelect(&plStack_120);
        if (iVar6 == 0) {
          puVar13 = (undefined8 *)sqlite3SrcListLookup(param_1,param_7);
          if (puVar13 == (undefined8 *)0x0) {
            cVar1 = *(char *)(lVar2 + 0xc4);
          }
          else {
            if (*(char *)((long)puVar13 + 0x3f) != '\x01') {
              if (local_130 != (undefined8 *)0x0) {
                lVar9 = sqlite3DbStrNDup(lVar2,*local_130,*(undefined4 *)(local_130 + 1));
                lVar14 = lVar9;
                sqlite3Dequote();
                if (lVar14 != 0) {
                  iVar6 = sqlite3CheckObjectName(param_1,lVar14,"trigger",*puVar13);
                  if (iVar6 == 0) {
                    bVar19 = *(byte *)((long)param_1 + 0x10c);
                    if ((bVar19 < 2) &&
                       (lVar14 = findElementWithHash(*(long *)(*(long *)(lVar2 + 0x20) + 0x18 +
                                                              lVar8) + 0x38,lVar9,0),
                       *(long *)(lVar14 + 0x10) != 0)) {
                      if (param_10 == 0) {
                        sqlite3ErrorMsg(param_1,"trigger %T already exists",local_130);
                      }
                      else {
                        plVar10 = (long *)param_1[0x14];
                        if ((long *)param_1[0x14] == (long *)0x0) {
                          plVar10 = param_1;
                        }
                        uVar7 = 1 << ((byte)iVar17 & 0x1f);
                        if (((*(uint *)((long)plVar10 + 0x74) & uVar7) == 0) &&
                           (*(uint *)((long)plVar10 + 0x74) =
                                 *(uint *)((long)plVar10 + 0x74) | uVar7, iVar17 == 1)) {
                          sqlite3OpenTempDatabase();
                        }
                      }
                    }
                    else {
                      pbVar3 = (byte *)*puVar13;
                      if (pbVar3 == (byte *)0x0) {
LAB_0049402f:
                        local_16c = param_4;
                        if (*(char *)((long)puVar13 + 0x3f) == '\x02') {
                          if (param_4 == 0x41) {
                            if (bVar19 < 2) goto LAB_00494221;
LAB_00494214:
                            local_16c = 0x21;
                            goto LAB_00494050;
                          }
                          pcVar15 = "AFTER";
                          if (param_4 == 0x21) {
                            pcVar15 = "BEFORE";
                          }
                          sqlite3ErrorMsg(param_1,"cannot create %s trigger on view: %S",pcVar15,
                                          param_7 + 8);
                          cVar1 = *(char *)(lVar2 + 0xc4);
                        }
                        else {
                          if (param_4 != 0x41) {
                            if (bVar19 < 2) {
LAB_00494221:
                              lVar14 = puVar13[0xc];
                              puVar4 = *(undefined8 **)(lVar2 + 0x20);
                              if (lVar14 == 0) {
                                uVar18 = puVar4[-0x20000];
                                if (param_9 == 0) goto LAB_0049436e;
LAB_00494421:
                                iVar17 = sqlite3AuthCheck(param_1,5,lVar9,pbVar3,puVar4[4]);
                                if (iVar17 != 0) goto LAB_00493ff0;
LAB_00494393:
                                pcVar15 = "sqlite_master";
LAB_004942a8:
                                iVar17 = sqlite3AuthCheck(param_1,0x12,pcVar15,0,uVar18);
                                if (iVar17 == 0) {
                                  if (param_4 == 0x41) goto LAB_00494214;
                                  goto LAB_00494050;
                                }
                              }
                              else if (lVar14 == puVar4[3]) {
                                uVar18 = *puVar4;
                                if (param_9 != 0) goto LAB_00494421;
LAB_0049436e:
                                iVar17 = sqlite3AuthCheck(param_1,7,lVar9,pbVar3,uVar18);
                                if (iVar17 == 0) goto LAB_00494393;
                              }
                              else {
                                iVar17 = 0;
                                puVar5 = puVar4;
                                do {
                                  puVar12 = puVar5 + 4;
                                  iVar17 = iVar17 + 1;
                                  plVar10 = puVar5 + 7;
                                  puVar5 = puVar12;
                                } while (lVar14 != *plVar10);
                                uVar18 = *puVar12;
                                if (param_9 == 0) {
                                  if (iVar17 != 1) goto LAB_0049436e;
                                  iVar17 = sqlite3AuthCheck(param_1,5,lVar9,pbVar3,uVar18);
                                  if (iVar17 == 0) goto LAB_004942a1;
                                }
                                else {
                                  iVar6 = sqlite3AuthCheck(param_1,5,lVar9,pbVar3,puVar4[4]);
                                  if (iVar6 == 0) {
                                    pcVar15 = "sqlite_master";
                                    if (iVar17 == 1) {
LAB_004942a1:
                                      pcVar15 = "sqlite_temp_master";
                                    }
                                    goto LAB_004942a8;
                                  }
                                }
                              }
                            }
                            else {
LAB_00494050:
                              plVar10 = (long *)sqlite3DbMallocZero(lVar2,0x48);
                              if (plVar10 != (long *)0x0) {
                                uVar18 = *(undefined8 *)(param_7 + 0x18);
                                *plVar10 = lVar9;
                                lVar9 = sqlite3DbStrDup(lVar2,uVar18);
                                plVar10[1] = lVar9;
                                lVar14 = puVar13[0xc];
                                plVar10[5] = *(long *)(*(long *)(lVar2 + 0x20) + 0x18 + lVar8);
                                plVar10[6] = lVar14;
                                *(undefined1 *)(plVar10 + 2) = param_5;
                                *(char *)((long)plVar10 + 0x11) = (local_16c != 0x21) + '\x01';
                                if (*(byte *)((long)param_1 + 0x10c) < 2) {
                                  if (param_8 == 0) {
                                    plVar10[3] = 0;
                                    plVar10[4] = param_6;
                                    param_1[0x29] = (long)plVar10;
                                    sqlite3SrcListDelete(lVar2,param_7);
                                  }
                                  else {
                                    lVar8 = exprDup(lVar2,param_8,1,0);
                                    plVar10[4] = param_6;
                                    plVar10[3] = lVar8;
                                    param_1[0x29] = (long)plVar10;
                                    sqlite3SrcListDelete(lVar2,param_7);
                                    sqlite3ExprDeleteNN(lVar2,param_8);
                                  }
                                }
                                else {
                                  plVar11 = (long *)param_1[0x31];
                                  if (plVar11 != (long *)0x0) {
                                    do {
                                      if (*(long *)(param_7 + 0x18) == *plVar11) {
                                        *plVar11 = lVar9;
                                        break;
                                      }
                                      plVar11 = (long *)plVar11[3];
                                    } while (plVar11 != (long *)0x0);
                                  }
                                  plVar10[3] = param_8;
                                  plVar10[4] = param_6;
                                  param_1[0x29] = (long)plVar10;
                                  sqlite3SrcListDelete(lVar2,param_7);
                                }
                                if ((param_1[0x29] == 0) &&
                                   (*(char *)((long)plVar10 + 0x12) == '\0')) {
                                  sqlite3DeleteTrigger_part_0(lVar2,plVar10);
                                }
                                goto LAB_00493e6b;
                              }
                            }
                            goto LAB_00493ff0;
                          }
                          sqlite3ErrorMsg(param_1,"cannot create INSTEAD OF trigger on table: %S",
                                          param_7 + 8);
                          cVar1 = *(char *)(lVar2 + 0xc4);
                        }
                        if (cVar1 == '\x01') {
                          *(byte *)(lVar2 + 0xc6) = *(byte *)(lVar2 + 0xc6) | 1;
                        }
                      }
                      else {
                        pcVar15 = "sqlite_";
                        pbVar16 = pbVar3;
                        do {
                          if ((*pbVar16 == 0) ||
                             (sqlite3UpperToLower[*pbVar16] != sqlite3UpperToLower[(byte)*pcVar15]))
                          {
                            if (sqlite3UpperToLower[*pbVar16] != sqlite3UpperToLower[(byte)*pcVar15]
                               ) goto LAB_0049402f;
                            break;
                          }
                          pbVar16 = pbVar16 + 1;
                          pcVar15 = pcVar15 + 1;
                        } while (pbVar16 != pbVar3 + 7);
                        sqlite3ErrorMsg(param_1,"cannot create trigger on system table");
                      }
                    }
                  }
LAB_00493ff0:
                  sqlite3DbFreeNN(lVar2,lVar9);
                }
              }
              goto LAB_00493e40;
            }
            sqlite3ErrorMsg(param_1,"cannot create triggers on virtual tables");
            cVar1 = *(char *)(lVar2 + 0xc4);
          }
          if (cVar1 == '\x01') {
            *(byte *)(lVar2 + 0xc6) = *(byte *)(lVar2 + 0xc6) | 1;
          }
        }
      }
    }
  }
  else {
    sqlite3ErrorMsg(param_1,"temporary trigger may not have qualified name");
  }
LAB_00493e40:
  sqlite3SrcListDelete(lVar2,param_7);
  if (param_6 != 0) {
    sqlite3IdListDelete_part_0(lVar2,param_6);
  }
  if (param_8 != 0) {
    sqlite3ExprDeleteNN(lVar2,param_8);
  }
LAB_00493e6b:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

