
void sqlite3AlterRenameColumn(long *param_1,long param_2,undefined8 *param_3,undefined8 *param_4)

{
  byte bVar1;
  long lVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  int iVar5;
  int iVar6;
  undefined8 *puVar7;
  long lVar8;
  long *plVar9;
  long lVar10;
  char *pcVar11;
  long lVar12;
  undefined8 *puVar13;
  undefined8 extraout_RDX;
  int iVar14;
  ulong uVar15;
  bool bVar16;
  undefined8 uStack_70;
  
  lVar2 = *param_1;
  puVar7 = (undefined8 *)sqlite3LocateTableItem(param_1,0,param_2 + 8);
  if (puVar7 != (undefined8 *)0x0) {
    iVar5 = isAlterableTable(param_1,puVar7);
    if (iVar5 == 0) {
      if (*(char *)((long)puVar7 + 0x3f) == '\x02') {
        pcVar11 = "view";
      }
      else {
        if (*(char *)((long)puVar7 + 0x3f) != '\x01') {
          lVar8 = puVar7[0xc];
          puVar13 = *(undefined8 **)(lVar2 + 0x20);
          if (lVar8 == 0) {
            puVar13 = puVar13 + -0x20000;
            iVar5 = -0x8000;
          }
          else {
            iVar5 = 0;
            if (lVar8 != puVar13[3]) {
              iVar5 = 0;
              puVar4 = puVar13;
              do {
                puVar13 = puVar4 + 4;
                iVar5 = iVar5 + 1;
                plVar9 = puVar4 + 7;
                puVar4 = puVar13;
              } while (lVar8 != *plVar9);
            }
          }
          uVar3 = *puVar13;
          iVar6 = sqlite3AuthCheck(param_1,0x1a,uVar3,*puVar7,0);
          if (iVar6 == 0) {
            lVar8 = sqlite3DbStrNDup(lVar2,*param_3,*(undefined4 *)(param_3 + 1));
            sqlite3Dequote(lVar8);
            if (lVar8 != 0) {
              iVar14 = (int)*(short *)((long)puVar7 + 0x36);
              iVar6 = 0;
              if (iVar14 < 1) {
LAB_004ad3a2:
                if (iVar14 == iVar6) {
LAB_004ad5d1:
                  sqlite3ErrorMsg(param_1,"no such column: \"%s\"",lVar8);
                  sqlite3SrcListDelete(lVar2,param_2);
                }
                else {
                  bVar16 = iVar5 == 1;
                  *(undefined1 *)((long)param_1 + 0x1c) = 1;
                  sqlite3NestedParse(param_1,
                                     "SELECT 1 FROM \"%w\".sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, %d, %Q, %d)=NULL "
                                     ,uVar3,uVar3,bVar16,"",0);
                  if (iVar5 == 1) {
                    sqlite3NestedParse(param_1,
                                       "UPDATE \"%w\".sqlite_master SET sql = sqlite_rename_quotefix(%Q, sql)WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\'"
                                       ,uVar3,uVar3,0x4ad331);
                  }
                  else {
                    sqlite3NestedParse(param_1,
                                       "SELECT 1 FROM temp.sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, 1, %Q, %d)=NULL "
                                       ,uVar3,"",0);
                    sqlite3NestedParse(param_1,
                                       "UPDATE \"%w\".sqlite_master SET sql = sqlite_rename_quotefix(%Q, sql)WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\'"
                                       ,uVar3,uVar3);
                    sqlite3NestedParse(param_1,
                                       "UPDATE temp.sqlite_master SET sql = sqlite_rename_quotefix(\'temp\', sql)WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\'"
                                      );
                  }
                  plVar9 = (long *)param_1[0x14];
                  if ((long *)param_1[0x14] == (long *)0x0) {
                    plVar9 = param_1;
                  }
                  *(undefined1 *)((long)plVar9 + 0x21) = 1;
                  lVar10 = sqlite3DbStrNDup(lVar2,*param_4,*(undefined4 *)(param_4 + 1));
                  lVar12 = lVar10;
                  sqlite3Dequote();
                  if (lVar12 == 0) {
                    sqlite3SrcListDelete(lVar2,param_2);
                  }
                  else {
                    uStack_70 = *puVar7;
                    uVar15 = (ulong)((byte)sqlite3CtypeMap[*(byte *)*param_4] & 0x80);
                    sqlite3NestedParse(param_1,
                                       "UPDATE \"%w\".sqlite_master SET sql = sqlite_rename_column(sql, type, name, %Q, %Q, %d, %Q, %d, %d) WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\'  AND (type != \'index\' OR tbl_name = %Q)"
                                       ,uVar3,uVar3,uStack_70,iVar6,lVar10,uVar15,bVar16);
                    sqlite3NestedParse(param_1,
                                       "UPDATE temp.sqlite_master SET sql = sqlite_rename_column(sql, type, name, %Q, %Q, %d, %Q, %d, 1) WHERE type IN (\'trigger\', \'view\')"
                                       ,uVar3,*puVar7,iVar6,lVar10);
                    if (param_1[2] != 0) {
                      uStack_70 = 0x4ad517;
                      renameReloadSchema_part_0(param_1,iVar5,1,uVar15);
                    }
                    *(undefined1 *)((long)param_1 + 0x1c) = 1;
                    sqlite3NestedParse(param_1,
                                       "SELECT 1 FROM \"%w\".sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, %d, %Q, %d)=NULL "
                                       ,uVar3,uVar3,bVar16,"after rename",1);
                    if (iVar5 != 1) {
                      sqlite3NestedParse(param_1,
                                         "SELECT 1 FROM temp.sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, 1, %Q, %d)=NULL "
                                         ,uVar3,"after rename",1);
                      uStack_70 = extraout_RDX;
                    }
                    sqlite3SrcListDelete(lVar2,param_2,uStack_70);
                    sqlite3DbFreeNN(lVar2,lVar8);
                    lVar8 = lVar10;
                  }
                }
                sqlite3DbFreeNN(lVar2,lVar8);
                return;
              }
              plVar9 = (long *)puVar7[1];
LAB_004ad360:
              lVar12 = 0;
              do {
                bVar1 = *(byte *)(*plVar9 + lVar12);
                if (bVar1 == *(byte *)(lVar8 + lVar12)) {
                  if (bVar1 == 0) goto LAB_004ad3a2;
                }
                else if (sqlite3UpperToLower[bVar1] !=
                         sqlite3UpperToLower[*(byte *)(lVar8 + lVar12)]) goto LAB_004ad5c0;
                lVar12 = lVar12 + 1;
              } while( true );
            }
          }
          goto LAB_004ad282;
        }
        pcVar11 = "virtual table";
      }
      sqlite3ErrorMsg(param_1,"cannot %s %s \"%s\"","rename columns of",pcVar11,*puVar7);
    }
  }
LAB_004ad282:
  sqlite3SrcListDelete(lVar2,param_2);
  return;
LAB_004ad5c0:
  iVar6 = iVar6 + 1;
  plVar9 = plVar9 + 2;
  if (iVar6 == iVar14) goto LAB_004ad5d1;
  goto LAB_004ad360;
}

