
void sqlite3AlterRenameTable(long *param_1,long param_2,undefined8 *param_3)

{
  long lVar1;
  undefined8 uVar2;
  code *pcVar3;
  byte bVar4;
  long lVar5;
  int iVar6;
  undefined8 *puVar7;
  byte *pbVar8;
  long lVar9;
  long *plVar10;
  byte *pbVar11;
  byte *pbVar12;
  byte bVar13;
  byte *extraout_RDX;
  byte *extraout_RDX_00;
  byte *extraout_RDX_01;
  byte *extraout_RDX_02;
  int iVar14;
  char *pcVar15;
  long lVar16;
  long *plVar17;
  undefined1 auVar18 [16];
  byte *pbVar19;
  long local_50;
  
  lVar1 = *param_1;
  if ((*(char *)(lVar1 + 99) != '\0') ||
     (puVar7 = (undefined8 *)sqlite3LocateTableItem(param_1,0,param_2 + 8),
     puVar7 == (undefined8 *)0x0)) {
LAB_004ac3aa:
    sqlite3SrcListDelete(lVar1,param_2);
    return;
  }
  lVar9 = puVar7[0xc];
  if (lVar9 == 0) {
    lVar16 = -0x100000;
    iVar14 = -0x8000;
  }
  else if (lVar9 == *(long *)(*(long *)(*param_1 + 0x20) + 0x18)) {
    lVar16 = 0;
    iVar14 = 0;
  }
  else {
    iVar14 = 0;
    lVar5 = 0x20;
    do {
      lVar16 = lVar5;
      iVar14 = iVar14 + 1;
      lVar5 = lVar16 + 0x20;
    } while (lVar9 != *(long *)(*(long *)(*param_1 + 0x20) + -8 + lVar16 + 0x20));
  }
  uVar2 = *(undefined8 *)(*(long *)(lVar1 + 0x20) + lVar16);
  pbVar8 = (byte *)sqlite3DbStrNDup(lVar1,*param_3,*(undefined4 *)(param_3 + 1));
  sqlite3Dequote(pbVar8);
  if (pbVar8 == (byte *)0x0) goto LAB_004ac3aa;
  lVar9 = sqlite3FindTable(lVar1,pbVar8,uVar2);
  if (((lVar9 == 0) && (lVar9 = sqlite3FindIndex(lVar1,pbVar8,uVar2), lVar9 == 0)) &&
     (iVar6 = sqlite3IsShadowTableOf(lVar1,puVar7,pbVar8), iVar6 == 0)) {
    iVar6 = isAlterableTable(param_1,puVar7);
    pbVar19 = extraout_RDX;
    if ((iVar6 == 0) &&
       (iVar6 = sqlite3CheckObjectName(param_1,pbVar8,"table",pbVar8), pbVar19 = extraout_RDX_00,
       iVar6 == 0)) {
      pbVar19 = (byte *)*puVar7;
      if (*(char *)((long)puVar7 + 0x3f) == '\x02') {
        pcVar15 = "view %s may not be altered";
        goto LAB_004ac482;
      }
      iVar6 = sqlite3AuthCheck(param_1,0x1a,uVar2,pbVar19,0);
      pbVar19 = extraout_RDX_01;
      if ((iVar6 == 0) &&
         (iVar6 = sqlite3ViewGetColumnNames(param_1,puVar7), pbVar19 = extraout_RDX_02, iVar6 == 0))
      {
        plVar17 = (long *)0x0;
        if (*(char *)((long)puVar7 + 0x3f) == '\x01') {
          plVar10 = (long *)puVar7[10];
          while( true ) {
            if (plVar10 == (long *)0x0) {
                    /* WARNING: Does not return */
              pcVar3 = (code *)invalidInstructionException();
              (*pcVar3)();
            }
            if (lVar1 == *plVar10) break;
            plVar10 = (long *)plVar10[5];
          }
          if (*(long *)(*(long *)plVar10[2] + 0x98) != 0) {
            plVar17 = plVar10;
          }
        }
        local_50 = param_1[2];
        if (local_50 == 0) {
          auVar18 = sqlite3GetVdbe_part_0(param_1);
          pbVar19 = auVar18._8_8_;
          local_50 = auVar18._0_8_;
          if (local_50 == 0) goto LAB_004ac623;
        }
        plVar10 = (long *)param_1[0x14];
        if ((long *)param_1[0x14] == (long *)0x0) {
          plVar10 = param_1;
        }
        *(undefined1 *)((long)plVar10 + 0x21) = 1;
        pbVar12 = (byte *)*puVar7;
        iVar6 = 0;
        pbVar19 = pbVar12;
        bVar4 = *pbVar12;
        while ((bVar4 != 0 && (pbVar19 != &DAT_ffffffffffffffff))) {
          pbVar11 = pbVar19 + 1;
          bVar13 = pbVar19[1];
          if (0xbf < bVar4) {
            while ((bVar13 & 0xc0) == 0x80) {
              pbVar19 = pbVar11 + 1;
              pbVar11 = pbVar11 + 1;
              bVar13 = *pbVar19;
            }
          }
          iVar6 = iVar6 + 1;
          pbVar19 = pbVar11;
          bVar4 = bVar13;
        }
        sqlite3NestedParse(param_1,
                           "UPDATE \"%w\".sqlite_master SET sql = sqlite_rename_table(%Q, type, name, sql, %Q, %Q, %d) WHERE (type!=\'index\' OR tbl_name=%Q COLLATE nocase)AND   name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\'"
                           ,uVar2,uVar2,pbVar12,pbVar8,iVar14 == 1,pbVar12);
        pbVar11 = pbVar8;
        sqlite3NestedParse(param_1,
                           "UPDATE %Q.sqlite_master SET tbl_name = %Q, name = CASE WHEN type=\'table\' THEN %Q WHEN name LIKE \'sqliteX_autoindex%%\' ESCAPE \'X\'      AND type=\'index\' THEN \'sqlite_autoindex_\' || %Q || substr(name,%d+18) ELSE name END WHERE tbl_name=%Q COLLATE nocase AND (type=\'table\' OR type=\'index\' OR type=\'trigger\');"
                           ,uVar2,pbVar8,pbVar8,pbVar8,iVar6,pbVar12);
        pbVar19 = (byte *)0x4ac6c8;
        lVar9 = sqlite3FindTable(lVar1,"sqlite_sequence",uVar2);
        if (lVar9 != 0) {
          pbVar19 = (byte *)0x4ac6ee;
          pbVar11 = pbVar8;
          sqlite3NestedParse(param_1,"UPDATE \"%w\".sqlite_sequence set name = %Q WHERE name = %Q",
                             uVar2,pbVar8,*puVar7);
        }
        if (iVar14 != 1) {
          pbVar19 = pbVar8;
          sqlite3NestedParse(param_1,
                             "UPDATE sqlite_temp_schema SET sql = sqlite_rename_table(%Q, type, name, sql, %Q, %Q, 1), tbl_name = CASE WHEN tbl_name=%Q COLLATE nocase AND   sqlite_rename_test(%Q, sql, type, name, 1, \'after rename\', 0) THEN %Q ELSE tbl_name END WHERE type IN (\'view\', \'trigger\')"
                             ,uVar2,pbVar12,pbVar8,pbVar12,uVar2);
          pbVar11 = pbVar12;
        }
        if (plVar17 != (long *)0x0) {
          iVar6 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar6;
          sqlite3VdbeLoadString(local_50,iVar6,pbVar8);
          sqlite3VdbeAddOp4(local_50,0xad,iVar6,0,0,plVar17,0xfffffffffffffff4);
          pbVar19 = pbVar11;
        }
        if (param_1[2] != 0) {
          pbVar19 = (byte *)0x4ac787;
          renameReloadSchema_part_0(param_1,iVar14,1);
        }
        *(undefined1 *)((long)param_1 + 0x1c) = 1;
        sqlite3NestedParse(param_1,
                           "SELECT 1 FROM \"%w\".sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, %d, %Q, %d)=NULL "
                           ,uVar2,uVar2,iVar14 == 1,"after rename",0);
        if (iVar14 != 1) {
          sqlite3NestedParse(param_1,
                             "SELECT 1 FROM temp.sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, 1, %Q, %d)=NULL "
                             ,uVar2,"after rename",0);
          sqlite3SrcListDelete(lVar1,param_2);
          goto LAB_004ac497;
        }
      }
    }
LAB_004ac623:
    sqlite3SrcListDelete(lVar1,param_2,pbVar19);
  }
  else {
    pcVar15 = "there is already another table or index with this name: %s";
    pbVar19 = pbVar8;
LAB_004ac482:
    sqlite3ErrorMsg(param_1,pcVar15,pbVar19);
    sqlite3SrcListDelete(lVar1,param_2);
  }
LAB_004ac497:
  sqlite3DbFreeNN(lVar1,pbVar8);
  return;
}

