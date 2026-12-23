
void sqlite3BeginTrigger(long *param_1,long param_2,long param_3,int param_4,undefined1 param_5,
                        long param_6,long param_7,long param_8,int param_9,int param_10)

{
  byte bVar1;
  uint uVar2;
  int iVar3;
  long lVar4;
  char *pcVar5;
  undefined8 *puVar6;
  undefined8 uVar7;
  undefined4 uVar8;
  long *plVar9;
  undefined8 uVar10;
  undefined1 uVar11;
  long lVar12;
  byte *pbVar13;
  long lVar14;
  byte *pbVar15;
  long lVar16;
  ulong uVar17;
  long *plVar18;
  undefined8 *puVar19;
  undefined8 uVar20;
  ulong uVar21;
  long *local_150;
  long *plStack_148;
  code *local_140;
  code *pcStack_138;
  code *local_130;
  undefined4 local_128;
  undefined2 local_124;
  long **local_120;
  undefined8 uStack_118;
  undefined1 local_110;
  undefined8 local_108;
  char *pcStack_100;
  long local_f8;
  undefined8 local_f0;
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
  
  lVar16 = *param_1;
  lVar4 = param_2;
  if (param_9 == 0) {
    if (*(int *)(param_3 + 8) == 0) {
      uVar17 = (ulong)*(byte *)(lVar16 + 0xc4);
    }
    else {
      if (*(char *)(lVar16 + 0xc5) != '\0') {
        pcVar5 = "corrupt database";
        goto LAB_01099ff0;
      }
      uVar2 = sqlite3FindDb(lVar16);
      uVar17 = (ulong)uVar2;
      lVar4 = param_3;
      if ((int)uVar2 < 0) {
        sqlite3ErrorMsg(param_1,"unknown database %T",param_2);
        goto LAB_0109a2c4;
      }
    }
    if (param_7 != 0) {
LAB_0109a04c:
      if (*(char *)(lVar16 + 99) == '\0') {
        uVar2 = (uint)uVar17;
        if ((uVar2 != 1) && (*(char *)(lVar16 + 0xc5) != '\0')) {
          puVar6 = *(undefined8 **)(param_7 + 0x10);
          if (puVar6 != (undefined8 *)0x0) {
            if (*(long *)(lVar16 + 0x2f8) == 0) {
              if (puVar6 < *(undefined8 **)(lVar16 + 0x1e8)) {
                if (puVar6 < *(undefined8 **)(lVar16 + 0x1d8)) {
                  if (puVar6 < *(undefined8 **)(lVar16 + 0x1e0)) goto LAB_0109a0d8;
                  uVar10 = *(undefined8 *)(lVar16 + 0x1c0);
                  *(undefined8 **)(lVar16 + 0x1c0) = puVar6;
                }
                else {
                  uVar10 = *(undefined8 *)(lVar16 + 0x1d0);
                  *(undefined8 **)(lVar16 + 0x1d0) = puVar6;
                }
                *puVar6 = uVar10;
              }
              else {
LAB_0109a0d8:
                if (sqlite3Config != 0) {
                  iVar3 = (*DAT_01118580)(puVar6);
                  sqlite3Stat = sqlite3Stat - iVar3;
                  DAT_0111a540 = DAT_0111a540 + -1;
                }
                (*DAT_01118570)(puVar6);
              }
            }
            else {
              measureAllocationSize(lVar16);
            }
          }
          *(undefined8 *)(param_7 + 0x10) = 0;
        }
        plVar18 = (long *)(param_7 + 8);
        if (*plVar18 == 0) {
          puVar6 = (undefined8 *)(param_7 + 0x10);
        }
        else {
          lVar12 = -0x100000000;
          plVar9 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
          do {
            lVar14 = *plVar9;
            lVar12 = lVar12 + 0x100000000;
            plVar9 = plVar9 + 4;
          } while (lVar14 != *plVar18);
          puVar6 = (undefined8 *)(*(long *)(*param_1 + 0x20) + (lVar12 >> 0x1b));
        }
        lVar12 = sqlite3LocateTable(param_1,0,*(undefined8 *)(param_7 + 0x18),*puVar6);
        lVar14 = *(long *)(param_7 + 0x28);
        if ((lVar14 != 0) &&
           (((*param_1 != 0 && (*(long *)(*param_1 + 0x2f8) != 0)) ||
            (iVar3 = *(int *)(lVar14 + 0x2c) + -1, *(int *)(lVar14 + 0x2c) = iVar3, iVar3 == 0)))) {
          deleteTable();
        }
        *(long *)(param_7 + 0x28) = lVar12;
        if ((lVar12 != 0) &&
           (*(int *)(lVar12 + 0x2c) = *(int *)(lVar12 + 0x2c) + 1,
           (*(ushort *)(param_7 + 0x45) >> 1 & 1) != 0)) {
          puVar6 = *(undefined8 **)(lVar12 + 0x10);
          if (puVar6 != (undefined8 *)0x0) {
LAB_0109a224:
            pbVar13 = (byte *)*puVar6;
            pbVar15 = *(byte **)(param_7 + 0x68);
            do {
              bVar1 = *pbVar13;
              if (bVar1 == *pbVar15) {
                if (bVar1 == 0) {
                  *(undefined8 **)(param_7 + 0x70) = puVar6;
                  goto LAB_0109a294;
                }
              }
              else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar15])
              goto LAB_0109a260;
              pbVar13 = pbVar13 + 1;
              pbVar15 = pbVar15 + 1;
            } while( true );
          }
LAB_0109a268:
          sqlite3ErrorMsg(param_1,"no such index: %s",*(byte **)(param_7 + 0x68),0);
          lVar12 = 0;
          *(undefined1 *)((long)param_1 + 0x1d) = 1;
        }
LAB_0109a294:
        if (((*(char *)(lVar16 + 0xc5) == '\0') && (*(int *)(param_3 + 8) == 0)) && (lVar12 != 0)) {
          if (*(long *)(lVar12 + 0x60) == *(long *)(*(long *)(lVar16 + 0x20) + 0x38)) {
            uVar2 = 1;
          }
          uVar17 = (ulong)uVar2;
        }
        if (*(char *)(lVar16 + 99) == '\0') {
          local_110 = (int)uVar17 == 1;
          local_140 = fixExprCb;
          pcStack_138 = fixSelectCb;
          puVar6 = (undefined8 *)(*(long *)(*param_1 + 0x20) + uVar17 * 0x20);
          local_130 = sqlite3WalkWinDefnDummyCallback;
          local_108 = *puVar6;
          uStack_118 = puVar6[3];
          local_128 = 0;
          pcStack_100 = "trigger";
          local_120 = &local_150;
          local_124 = 0;
          local_150 = param_1;
          plStack_148 = param_1;
          local_f8 = lVar4;
          if (param_7 != 0) {
            uStack_e8 = 0;
            local_f0 = 0;
            uStack_d8 = 0;
            uStack_e0 = 0;
            local_d0 = 0;
            uStack_b8 = 0;
            uStack_c0 = 0;
            uStack_a8 = 0;
            local_b0 = 0;
            uStack_98 = 0;
            uStack_a0 = 0;
            uStack_88 = 0;
            local_90 = 0;
            uStack_78 = 0;
            uStack_80 = 0;
            lStack_c8 = param_7;
            iVar3 = sqlite3WalkSelect(&plStack_148,&local_f0);
            if (iVar3 != 0) goto LAB_0109a2c4;
          }
          puVar6 = (undefined8 *)sqlite3SrcListLookup(param_1,param_7);
          if (puVar6 == (undefined8 *)0x0) {
LAB_0109a3e8:
            puVar19 = (undefined8 *)0x0;
LAB_0109a3ec:
            if (*(char *)(lVar16 + 0xc4) == '\x01') {
              *(byte *)(lVar16 + 0xc6) = *(byte *)(lVar16 + 0xc6) | 1;
            }
            if (puVar19 == (undefined8 *)0x0) goto LAB_0109a2c4;
          }
          else {
            if (*(char *)((long)puVar6 + 0x3f) == '\x01') {
              sqlite3ErrorMsg(param_1,"cannot create triggers on virtual tables");
              goto LAB_0109a3e8;
            }
            puVar19 = (undefined8 *)sqlite3NameFromToken(lVar16,lVar4);
            if (puVar19 == (undefined8 *)0x0) goto LAB_0109a2c4;
            iVar3 = sqlite3CheckObjectName(param_1,puVar19,"trigger",*puVar6);
            if (iVar3 == 0) {
              bVar1 = *(byte *)((long)param_1 + 0x10c);
              if ((bVar1 < 2) &&
                 (lVar12 = sqlite3HashFind(*(long *)(*(long *)(lVar16 + 0x20) + uVar17 * 0x20 + 0x18
                                                    ) + 0x38,puVar19), lVar12 != 0)) {
                if (param_10 == 0) {
                  sqlite3ErrorMsg(param_1,"trigger %T already exists",lVar4);
                }
                else {
                  sqlite3CodeVerifySchema(param_1,uVar17);
                }
                goto LAB_0109a68c;
              }
              uVar10 = *puVar6;
              iVar3 = sqlite3_strnicmp(uVar10,"sqlite_",7);
              if (iVar3 == 0) {
                sqlite3ErrorMsg(param_1,"cannot create trigger on system table");
                goto LAB_0109a68c;
              }
              if ((param_4 == 0x41) || (*(char *)((long)puVar6 + 0x3f) != '\x02')) {
                if ((param_4 != 0x41) || (*(char *)((long)puVar6 + 0x3f) == '\x02')) {
                  if (bVar1 < 2) {
                    lVar4 = *(long *)(lVar16 + 0x20);
                    if (puVar6[0xc] == 0) {
                      uVar21 = 0xffff8000;
                    }
                    else {
                      uVar21 = 0xffffffff;
                      plVar18 = (long *)(lVar4 + 0x18);
                      do {
                        lVar12 = *plVar18;
                        uVar21 = (ulong)((int)uVar21 + 1);
                        plVar18 = plVar18 + 4;
                      } while (lVar12 != puVar6[0xc]);
                    }
                    uVar20 = *(undefined8 *)
                              (lVar4 + (-(uVar21 >> 0x1f) & 0xffffffe000000000 | uVar21 << 5));
                    uVar7 = uVar20;
                    if (param_9 != 0) {
                      uVar7 = *(undefined8 *)(lVar4 + 0x20);
                    }
                    uVar8 = 5;
                    if ((int)uVar21 != 1 && param_9 == 0) {
                      uVar8 = 7;
                    }
                    iVar3 = sqlite3AuthCheck(param_1,uVar8,puVar19,uVar10,uVar7);
                    if (iVar3 == 0) {
                      pcVar5 = "sqlite_temp_master";
                      if ((int)uVar21 != 1) {
                        pcVar5 = "sqlite_master";
                      }
                      iVar3 = sqlite3AuthCheck(param_1,0x12,pcVar5,0,uVar20);
                      if (iVar3 == 0) goto LAB_0109a548;
                    }
                  }
                  else {
LAB_0109a548:
                    plVar18 = (long *)sqlite3DbMallocRawNN(lVar16,0x48);
                    if (plVar18 != (long *)0x0) {
                      *plVar18 = (long)puVar19;
                      plVar18[8] = 0;
                      plVar18[7] = 0;
                      plVar18[6] = 0;
                      plVar18[5] = 0;
                      plVar18[4] = 0;
                      plVar18[3] = 0;
                      plVar18[2] = 0;
                      plVar18[1] = 0;
                      lVar4 = sqlite3DbStrDup(lVar16,*(undefined8 *)(param_7 + 0x18));
                      lVar12 = *(long *)(lVar16 + 0x20);
                      bVar1 = *(byte *)((long)param_1 + 0x10c);
                      plVar18[1] = lVar4;
                      *(undefined1 *)(plVar18 + 2) = param_5;
                      lVar14 = puVar6[0xc];
                      plVar18[5] = *(long *)(lVar12 + uVar17 * 0x20 + 0x18);
                      plVar18[6] = lVar14;
                      uVar11 = 1;
                      if (param_4 != 0x21 && param_4 != 0x41) {
                        uVar11 = 2;
                      }
                      *(undefined1 *)((long)plVar18 + 0x11) = uVar11;
                      if (bVar1 < 2) {
                        if (param_8 == 0) {
                          lVar4 = 0;
                        }
                        else {
                          lVar4 = exprDup(lVar16,param_8,1,0);
                        }
                      }
                      else {
                        plVar9 = (long *)param_1[0x31];
                        if (plVar9 != (long *)0x0) {
                          do {
                            if (*plVar9 == *(long *)(param_7 + 0x18)) {
                              *plVar9 = lVar4;
                              break;
                            }
                            plVar9 = (long *)plVar9[3];
                          } while (plVar9 != (long *)0x0);
                        }
                        lVar4 = param_8;
                        param_8 = 0;
                      }
                      plVar18[3] = lVar4;
                      plVar18[4] = param_6;
                      param_6 = 0;
                      param_1[0x29] = (long)plVar18;
                      goto LAB_0109a2c8;
                    }
                  }
                  goto LAB_0109a68c;
                }
                sqlite3ErrorMsg(param_1,"cannot create INSTEAD OF trigger on table: %S",plVar18);
              }
              else {
                pcVar5 = "BEFORE";
                if (param_4 != 0x21) {
                  pcVar5 = "AFTER";
                }
                sqlite3ErrorMsg(param_1,"cannot create %s trigger on view: %S",pcVar5,plVar18);
              }
              goto LAB_0109a3ec;
            }
          }
LAB_0109a68c:
          if (*(long *)(lVar16 + 0x2f8) == 0) {
            if (puVar19 < *(undefined8 **)(lVar16 + 0x1e8)) {
              if (*(undefined8 **)(lVar16 + 0x1d8) <= puVar19) {
                uVar10 = *(undefined8 *)(lVar16 + 0x1d0);
                plVar18 = (long *)0x0;
                *(undefined8 **)(lVar16 + 0x1d0) = puVar19;
                *puVar19 = uVar10;
                goto LAB_0109a2c8;
              }
              if (*(undefined8 **)(lVar16 + 0x1e0) <= puVar19) {
                uVar10 = *(undefined8 *)(lVar16 + 0x1c0);
                plVar18 = (long *)0x0;
                *(undefined8 **)(lVar16 + 0x1c0) = puVar19;
                *puVar19 = uVar10;
                goto LAB_0109a2c8;
              }
            }
            if (sqlite3Config != 0) {
              iVar3 = (*DAT_01118580)(puVar19);
              sqlite3Stat = sqlite3Stat - iVar3;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(puVar19);
          }
          else {
            measureAllocationSize(lVar16,puVar19);
          }
        }
      }
    }
  }
  else if (*(int *)(param_3 + 8) == 0) {
    if (param_7 != 0) {
      uVar17 = 1;
      goto LAB_0109a04c;
    }
  }
  else {
    pcVar5 = "temporary trigger may not have qualified name";
LAB_01099ff0:
    sqlite3ErrorMsg(param_1,pcVar5);
  }
LAB_0109a2c4:
  plVar18 = (long *)0x0;
LAB_0109a2c8:
  sqlite3SrcListDelete(lVar16,param_7);
  sqlite3IdListDelete(lVar16,param_6);
  if (param_8 != 0) {
    sqlite3ExprDeleteNN(lVar16,param_8);
  }
  if (param_1[0x29] == 0) {
    sqlite3DeleteTrigger(lVar16,plVar18);
  }
  return;
LAB_0109a260:
  puVar6 = (undefined8 *)puVar6[5];
  if (puVar6 == (undefined8 *)0x0) goto LAB_0109a268;
  goto LAB_0109a224;
}

