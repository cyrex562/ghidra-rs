
void sqlite3AlterDropColumn(long *param_1,long param_2,undefined8 *param_3)

{
  long *plVar1;
  ushort uVar2;
  short sVar3;
  int iVar4;
  int iVar5;
  long lVar6;
  code *pcVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  undefined8 *puVar11;
  long lVar12;
  undefined8 *puVar13;
  long lVar14;
  undefined8 *puVar15;
  char *pcVar16;
  undefined1 *puVar17;
  int iVar18;
  long lVar19;
  int iVar20;
  uint uVar21;
  ulong uVar22;
  undefined8 uVar23;
  long *local_70;
  int local_64;
  int local_58;
  
  lVar6 = *param_1;
  if (((*(char *)(lVar6 + 99) != '\0') ||
      (puVar11 = (undefined8 *)sqlite3LocateTableItem(param_1,0,param_2 + 8),
      puVar11 == (undefined8 *)0x0)) || (iVar8 = isAlterableTable(param_1,puVar11), iVar8 != 0))
  goto LAB_004ad6da;
  if (*(char *)((long)puVar11 + 0x3f) == '\x02') {
    pcVar16 = "view";
  }
  else {
    pcVar16 = "virtual table";
    if (*(char *)((long)puVar11 + 0x3f) != '\x01') {
      lVar12 = sqlite3DbStrNDup(lVar6,*param_3,*(undefined4 *)(param_3 + 1));
      lVar19 = lVar12;
      sqlite3Dequote();
      if (lVar19 == 0) goto LAB_004ad6da;
      iVar8 = sqlite3ColumnIndex(puVar11,lVar19);
      if (iVar8 == -1) {
        sqlite3ErrorMsg(param_1,"no such column: \"%s\"",lVar12);
      }
      else {
        uVar2 = *(ushort *)(puVar11[1] + 0xe + (long)iVar8 * 0x10);
        if ((uVar2 & 9) == 0) {
          if (*(short *)((long)puVar11 + 0x36) < 2) {
            sqlite3ErrorMsg(param_1,"cannot drop column \"%s\": no other columns exist",lVar12);
          }
          else {
            lVar19 = puVar11[0xc];
            puVar15 = *(undefined8 **)(lVar6 + 0x20);
            if (lVar19 == 0) {
              puVar15 = puVar15 + -0x20000;
              iVar20 = -0x8000;
LAB_004adc06:
              uVar23 = *puVar15;
              *(undefined1 *)((long)param_1 + 0x1c) = 1;
              sqlite3NestedParse(param_1,
                                 "SELECT 1 FROM \"%w\".sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, %d, %Q, %d)=NULL "
                                 ,uVar23,uVar23,0,"",0);
LAB_004adc46:
              sqlite3NestedParse(param_1,
                                 "SELECT 1 FROM temp.sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, 1, %Q, %d)=NULL "
                                 ,uVar23,"",0);
              sqlite3NestedParse(param_1,
                                 "UPDATE \"%w\".sqlite_master SET sql = sqlite_rename_quotefix(%Q, sql)WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\'"
                                 ,uVar23,uVar23);
              sqlite3NestedParse(param_1,
                                 "UPDATE temp.sqlite_master SET sql = sqlite_rename_quotefix(\'temp\', sql)WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\'"
                                );
              sqlite3NestedParse(param_1,
                                 "UPDATE \"%w\".sqlite_master SET sql = sqlite_drop_column(%d, sql, %d) WHERE (type==\'table\' AND tbl_name=%Q COLLATE nocase)"
                                 ,uVar23,iVar20,iVar8,*puVar11);
              if (param_1[2] != 0) {
                renameReloadSchema_part_0(param_1,iVar20,2);
              }
              *(undefined1 *)((long)param_1 + 0x1c) = 1;
              sqlite3NestedParse(param_1,
                                 "SELECT 1 FROM \"%w\".sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, %d, %Q, %d)=NULL "
                                 ,uVar23,uVar23,0,"after drop column",1);
              sqlite3NestedParse(param_1,
                                 "SELECT 1 FROM temp.sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, 1, %Q, %d)=NULL "
                                 ,uVar23,"after drop column",1);
            }
            else {
              iVar20 = 0;
              if (lVar19 == puVar15[3]) goto LAB_004adc06;
              iVar20 = 0;
              do {
                puVar13 = puVar15 + 4;
                iVar20 = iVar20 + 1;
                plVar1 = puVar15 + 7;
                puVar15 = puVar13;
              } while (lVar19 != *plVar1);
              uVar23 = *puVar13;
              *(undefined1 *)((long)param_1 + 0x1c) = 1;
              sqlite3NestedParse(param_1,
                                 "SELECT 1 FROM \"%w\".sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, %d, %Q, %d)=NULL "
                                 ,uVar23,uVar23,iVar20 == 1,"",0);
              if (iVar20 != 1) goto LAB_004adc46;
              sqlite3NestedParse(param_1,
                                 "UPDATE \"%w\".sqlite_master SET sql = sqlite_rename_quotefix(%Q, sql)WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\'"
                                 ,uVar23,uVar23);
              sqlite3NestedParse(param_1,
                                 "UPDATE \"%w\".sqlite_master SET sql = sqlite_drop_column(%d, sql, %d) WHERE (type==\'table\' AND tbl_name=%Q COLLATE nocase)"
                                 ,uVar23,1,iVar8,*puVar11);
              if (param_1[2] != 0) {
                renameReloadSchema_part_0(param_1,1,2);
              }
              *(undefined1 *)((long)param_1 + 0x1c) = 1;
              sqlite3NestedParse(param_1,
                                 "SELECT 1 FROM \"%w\".sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, %d, %Q, %d)=NULL "
                                 ,uVar23,uVar23,1,"after drop column",1);
            }
            if (((int)param_1[6] == 0) &&
               ((*(byte *)(puVar11[1] + 0xe + (long)iVar8 * 0x10) & 0x20) == 0)) {
              local_70 = (long *)param_1[2];
              if (local_70 == (long *)0x0) {
                if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
                  *(undefined1 *)((long)param_1 + 0x23) = 1;
                }
                local_70 = (long *)sqlite3VdbeCreate(param_1);
              }
              iVar4 = *(int *)((long)param_1 + 0x34);
              *(int *)((long)param_1 + 0x34) = iVar4 + 1;
              sqlite3OpenTable(param_1,iVar4,iVar20,puVar11,0x65);
              local_58 = (int)local_70[0x13];
              if (local_58 < *(int *)((long)local_70 + 0x9c)) {
                *(int *)(local_70 + 0x13) = local_58 + 1;
                lVar14 = (long)local_58;
                lVar19 = local_70[0x12];
                *(int *)(lVar19 + 4 + lVar14 * 0x18) = iVar4;
                *(undefined8 *)(lVar19 + 8 + lVar14 * 0x18) = 0;
                *(undefined8 *)(lVar19 + 0x10 + lVar14 * 0x18) = 0;
                *(undefined4 *)(lVar19 + lVar14 * 0x18) = 0x26;
              }
              else {
                local_58 = growOp3(local_70,0x26,iVar4,0,0);
              }
              uVar21 = 0;
              iVar5 = (int)param_1[7];
              iVar20 = iVar5 + 1;
              *(int *)(param_1 + 7) = iVar20;
              if ((*(byte *)(puVar11 + 6) & 0x80) == 0) {
                sqlite3VdbeAddOp3(local_70,0x85,iVar4,iVar20,0);
                sVar3 = *(short *)((long)puVar11 + 0x36);
                lVar19 = 0;
                uVar21 = 0;
                iVar9 = (int)sVar3 + (int)param_1[7] + 1;
                *(int *)(param_1 + 7) = iVar9;
                if (0 < sVar3) goto LAB_004ada75;
LAB_004adf1c:
                local_64 = iVar5 + 2;
                *(int *)(param_1 + 7) = (int)param_1[7] + 1;
                sqlite3VdbeAddOp3(local_70,0x49,0,local_64,0);
                uVar21 = 1;
LAB_004add5f:
                local_64 = iVar5 + 2;
                sqlite3VdbeAddOp3(local_70,0x5f,local_64,uVar21,iVar9);
                if (lVar19 != 0) goto LAB_004add8d;
                sqlite3VdbeAddOp3(local_70,0x7e,iVar4,iVar9,iVar20);
              }
              else {
                lVar19 = puVar11[2];
                while( true ) {
                  if (lVar19 == 0) {
                    /* WARNING: Does not return */
                    pcVar7 = (code *)invalidInstructionException();
                    (*pcVar7)();
                  }
                  if ((*(byte *)(lVar19 + 99) & 3) == 2) break;
                  lVar19 = *(long *)(lVar19 + 0x28);
                }
                iVar9 = (uint)*(ushort *)(lVar19 + 0x60) + iVar20;
                *(int *)(param_1 + 7) = iVar9;
                if (*(short *)(lVar19 + 0x5e) == 0) {
                  iVar9 = iVar9 + 1;
                  *(int *)(param_1 + 7) = iVar9;
                  if (*(short *)((long)puVar11 + 0x36) < 1) goto LAB_004adf1c;
LAB_004ada75:
                  uVar22 = 0;
                  do {
                    if ((iVar8 != (int)uVar22) &&
                       ((*(byte *)(uVar22 * 0x10 + puVar11[1] + 0xe) & 0x20) == 0)) {
                      iVar18 = uVar21 + iVar5 + 2;
                      if (lVar19 == 0) {
LAB_004adaa0:
                        if ((int)*(short *)((long)puVar11 + 0x34) == (int)uVar22) {
                          sqlite3VdbeAddOp3(local_70,0x49,0,iVar18,0);
                        }
                        else {
                          sqlite3ExprCodeGetColumnOfTable
                                    (local_70,puVar11,iVar4,uVar22 & 0xffffffff);
                        }
                        uVar21 = uVar21 + 1;
                      }
                      else {
                        uVar2 = *(ushort *)(lVar19 + 0x60);
                        if (uVar2 != 0) {
                          lVar14 = 0;
                          do {
                            if (*(short *)(*(long *)(lVar19 + 8) + lVar14 * 2) == (short)uVar22) {
                              iVar18 = (int)(short)lVar14;
                              goto LAB_004adb36;
                            }
                            lVar14 = lVar14 + 1;
                          } while ((int)lVar14 < (int)(uint)uVar2);
                          iVar18 = -1;
LAB_004adb36:
                          lVar14 = 0;
                          do {
                            if ((short)iVar8 == *(short *)(*(long *)(lVar19 + 8) + lVar14 * 2)) {
                              iVar10 = (int)(short)lVar14;
                              goto LAB_004adb53;
                            }
                            lVar14 = lVar14 + 1;
                          } while ((int)lVar14 < (int)(uint)uVar2);
                          iVar10 = -1;
LAB_004adb53:
                          if ((int)(uint)*(ushort *)(lVar19 + 0x5e) <= iVar18) {
                            iVar18 = (iVar18 + iVar5 + 2) - (uint)(iVar10 < iVar18);
                            goto LAB_004adaa0;
                          }
                        }
                      }
                    }
                    uVar22 = uVar22 + 1;
                  } while ((int)uVar22 < (int)*(short *)((long)puVar11 + 0x36));
                  if (uVar21 == 0) goto LAB_004adf1c;
                  goto LAB_004add5f;
                }
                iVar9 = 0;
                do {
                  iVar18 = iVar9 + 1;
                  sqlite3VdbeAddOp3(local_70,0x5c,iVar4,iVar9,iVar5 + 2 + iVar9);
                  uVar2 = *(ushort *)(lVar19 + 0x5e);
                  uVar21 = (uint)uVar2;
                  iVar9 = iVar18;
                } while (iVar18 < (int)(uint)uVar2);
                iVar9 = (int)param_1[7] + 1;
                *(int *)(param_1 + 7) = iVar9;
                if (0 < *(short *)((long)puVar11 + 0x36)) goto LAB_004ada75;
                if (uVar2 == 0) goto LAB_004adf1c;
                sqlite3VdbeAddOp3(local_70,0x5f,iVar5 + 2,uVar2,iVar9);
LAB_004add8d:
                local_64 = iVar5 + 2;
                sqlite3VdbeAddOp4Int
                          (local_70,0x88,iVar4,iVar9,local_64,*(undefined2 *)(lVar19 + 0x5e));
              }
              if (0 < (int)local_70[0x13]) {
                *(undefined2 *)(local_70[0x12] + ((long)(int)local_70[0x13] * 3 + -3) * 8 + 2) = 2;
              }
              sqlite3VdbeAddOp3(local_70,5,iVar4,local_58 + 1,0);
              iVar8 = (int)local_70[0x13] + -1;
              if (-1 < local_58) {
                iVar8 = local_58;
              }
              puVar17 = &dummy_68;
              if (*(char *)(*local_70 + 99) == '\0') {
                puVar17 = (undefined1 *)(local_70[0x12] + (long)iVar8 * 0x18);
              }
              *(int *)(puVar17 + 8) = (int)local_70[0x13];
            }
          }
        }
        else {
          pcVar16 = "UNIQUE";
          if ((uVar2 & 1) != 0) {
            pcVar16 = "PRIMARY KEY";
          }
          sqlite3ErrorMsg(param_1,"cannot drop %s column: \"%s\"",pcVar16,lVar12);
        }
      }
      sqlite3DbFreeNN(lVar6,lVar12);
      goto LAB_004ad6da;
    }
  }
  sqlite3ErrorMsg(param_1,"cannot %s %s \"%s\"","drop column from",pcVar16,*puVar11);
LAB_004ad6da:
  sqlite3SrcListDelete(lVar6,param_2);
  return;
}

