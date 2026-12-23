
void sqlite3AlterRenameTable(long *param_1,long param_2,undefined8 *param_3)

{
  byte bVar1;
  int iVar2;
  undefined8 *puVar3;
  ____u8 dest;
  char *pcVar4;
  ____u8 puVar5;
  long *plVar6;
  byte *pbVar7;
  long *plVar8;
  long lVar9;
  ulong uVar10;
  byte bVar11;
  long lVar12;
  long lVar13;
  int iVar14;
  ulong uVar15;
  undefined8 uVar16;
  ____const_u8 src;
  ulong uVar17;
  byte *pbVar18;
  long *local_68;
  
  lVar13 = *param_1;
  if (*(char *)(lVar13 + 99) != '\0') {
LAB_0109be84:
    sqlite3SrcListDelete(lVar13,param_2);
    return;
  }
  if (*(long *)(param_2 + 8) == 0) {
    puVar3 = (undefined8 *)(param_2 + 0x10);
  }
  else {
    lVar9 = -0x100000000;
    plVar8 = (long *)(*(long *)(lVar13 + 0x20) + 0x18);
    do {
      lVar12 = *plVar8;
      lVar9 = lVar9 + 0x100000000;
      plVar8 = plVar8 + 4;
    } while (lVar12 != *(long *)(param_2 + 8));
    puVar3 = (undefined8 *)(*(long *)(lVar13 + 0x20) + (lVar9 >> 0x1b));
  }
  puVar3 = (undefined8 *)sqlite3LocateTable(param_1,0,*(undefined8 *)(param_2 + 0x18),*puVar3);
  if (puVar3 == (undefined8 *)0x0) goto LAB_0109be84;
  if (puVar3[0xc] == 0) {
    uVar15 = 0xffff8000;
  }
  else {
    uVar15 = 0xffffffff;
    plVar8 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
    do {
      lVar9 = *plVar8;
      uVar15 = (ulong)((int)uVar15 + 1);
      plVar8 = plVar8 + 4;
    } while (lVar9 != puVar3[0xc]);
  }
  if ((param_3 == (undefined8 *)0x0) || (src = (____const_u8)*param_3, src == (____const_u8)0x0))
  goto LAB_0109be84;
  uVar17 = (ulong)*(uint *)(param_3 + 1);
  uVar16 = *(undefined8 *)
            (*(long *)(lVar13 + 0x20) + (-(uVar15 >> 0x1f) & 0xffffffe000000000 | uVar15 << 5));
  dest = (____u8)sqlite3DbMallocRawNN(lVar13,uVar17 + 1);
  if (dest == (____u8)0x0) goto LAB_0109be84;
  memcpyFast(dest,src,uVar17);
  dest[uVar17] = 0;
  bVar11 = *dest;
  if ((char)sqlite3CtypeMap[bVar11] < '\0') {
    uVar17 = 0;
    bVar1 = 0x5d;
    if (bVar11 != 0x5b) {
      bVar1 = bVar11;
    }
    uVar10 = 1;
    do {
      bVar11 = dest[(int)uVar10];
      if (dest[(int)uVar10] == bVar1) {
        uVar10 = (long)(int)uVar10 + 1;
        bVar11 = bVar1;
        if (dest[uVar10] != bVar1) goto code_r0x0109bfdc;
      }
      dest[uVar17] = bVar11;
      uVar17 = uVar17 + 1;
      uVar10 = (ulong)((int)uVar10 + 1);
    } while( true );
  }
  goto LAB_0109bfe0;
code_r0x0109bfdc:
  dest[uVar17 & 0xffffffff] = 0;
LAB_0109bfe0:
  lVar9 = sqlite3FindTable(lVar13,dest,uVar16);
  if (((lVar9 == 0) && (lVar9 = sqlite3FindIndex(lVar13,dest,uVar16), lVar9 == 0)) &&
     (iVar2 = sqlite3IsShadowTableOf(lVar13,puVar3,dest), iVar2 == 0)) {
    iVar2 = isAlterableTable(param_1,puVar3);
    if ((iVar2 == 0) && (iVar2 = sqlite3CheckObjectName(param_1,dest,"table",dest), iVar2 == 0)) {
      puVar5 = (____u8)*puVar3;
      if (*(char *)((long)puVar3 + 0x3f) == '\x02') {
        pcVar4 = "view %s may not be altered";
        goto LAB_0109c02c;
      }
      iVar2 = sqlite3AuthCheck(param_1,0x1a,uVar16,puVar5,0);
      if ((iVar2 == 0) && (iVar2 = sqlite3ViewGetColumnNames(param_1,puVar3), iVar2 == 0)) {
        if (*(char *)((long)puVar3 + 0x3f) == '\x01') {
          plVar8 = puVar3 + 10;
          do {
            plVar6 = (long *)*plVar8;
            plVar8 = plVar6 + 5;
          } while (*plVar6 != lVar13);
          local_68 = (long *)0x0;
          if (*(long *)(*(long *)plVar6[2] + 0x98) != 0) {
            local_68 = plVar6;
          }
        }
        else {
          local_68 = (long *)0x0;
        }
        lVar9 = sqlite3GetVdbe(param_1);
        if (lVar9 != 0) {
          pbVar18 = (byte *)*puVar3;
          iVar2 = 0;
          plVar8 = param_1;
          if ((long *)param_1[0x14] != (long *)0x0) {
            plVar8 = (long *)param_1[0x14];
          }
          *(undefined1 *)((long)plVar8 + 0x21) = 1;
          if ((pbVar18 != (byte *)0xffffffffffffffff) && (bVar11 = *pbVar18, bVar11 != 0)) {
            iVar2 = 0;
            pbVar7 = pbVar18;
            do {
              if (bVar11 < 0xc0) {
                pbVar7 = pbVar7 + 1;
                bVar11 = *pbVar7;
              }
              else {
                do {
                  pbVar7 = pbVar7 + 1;
                  bVar11 = *pbVar7;
                } while ((char)bVar11 < -0x40);
              }
              iVar2 = iVar2 + 1;
            } while ((bVar11 != 0) && (pbVar7 != (byte *)0xffffffffffffffff));
          }
          iVar14 = (int)uVar15;
          sqlite3NestedParse(param_1,
                             "UPDATE \"%w\".sqlite_master SET sql = sqlite_rename_table(%Q, type, name, sql, %Q, %Q, %d) WHERE (type!=\'index\' OR tbl_name=%Q COLLATE nocase)AND   name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\'"
                             ,uVar16,uVar16,pbVar18,dest,iVar14 == 1,pbVar18);
          sqlite3NestedParse(param_1,
                             "UPDATE %Q.sqlite_master SET tbl_name = %Q, name = CASE WHEN type=\'table\' THEN %Q WHEN name LIKE \'sqliteX_autoindex%%\' ESCAPE \'X\'      AND type=\'index\' THEN \'sqlite_autoindex_\' || %Q || substr(name,%d+18) ELSE name END WHERE tbl_name=%Q COLLATE nocase AND (type=\'table\' OR type=\'index\' OR type=\'trigger\');"
                             ,uVar16,dest,dest,dest,iVar2,pbVar18);
          lVar12 = sqlite3FindTable(lVar13,"sqlite_sequence",uVar16);
          if (lVar12 != 0) {
            sqlite3NestedParse(param_1,"UPDATE \"%w\".sqlite_sequence set name = %Q WHERE name = %Q"
                               ,uVar16,dest,*puVar3);
          }
          if (iVar14 != 1) {
            sqlite3NestedParse(param_1,
                               "UPDATE sqlite_temp_schema SET sql = sqlite_rename_table(%Q, type, name, sql, %Q, %Q, 1), tbl_name = CASE WHEN tbl_name=%Q COLLATE nocase AND   sqlite_rename_test(%Q, sql, type, name, 1, \'after rename\', 0) THEN %Q ELSE tbl_name END WHERE type IN (\'view\', \'trigger\')"
                               ,uVar16,pbVar18,dest,pbVar18,uVar16,dest);
          }
          if (local_68 != (long *)0x0) {
            iVar2 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar2;
            sqlite3VdbeLoadString(lVar9,iVar2,dest);
            sqlite3VdbeAddOp4(lVar9,0xad,iVar2,0,0,local_68,0xfffffff4);
          }
          renameReloadSchema(param_1,uVar15,1);
          renameTestSchema(param_1,uVar16,iVar14 == 1,"after rename",0);
        }
      }
    }
  }
  else {
    pcVar4 = "there is already another table or index with this name: %s";
    puVar5 = dest;
LAB_0109c02c:
    sqlite3ErrorMsg(param_1,pcVar4,puVar5);
  }
  sqlite3SrcListDelete(lVar13,param_2);
  if (*(long *)(lVar13 + 0x2f8) != 0) {
    measureAllocationSize(lVar13,dest);
    return;
  }
  if (*(____u8 *)(lVar13 + 0x1e8) <= dest) {
LAB_0109c090:
    if (sqlite3Config != 0) {
      iVar2 = (*DAT_01118580)(dest);
      sqlite3Stat = sqlite3Stat - iVar2;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x0109c0f4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_01118570)(dest);
    return;
  }
  if (dest < *(____u8 *)(lVar13 + 0x1d8)) {
    if (dest < *(____u8 *)(lVar13 + 0x1e0)) goto LAB_0109c090;
    uVar16 = *(undefined8 *)(lVar13 + 0x1c0);
    *(____u8 *)(lVar13 + 0x1c0) = dest;
  }
  else {
    uVar16 = *(undefined8 *)(lVar13 + 0x1d0);
    *(____u8 *)(lVar13 + 0x1d0) = dest;
  }
  *(undefined8 *)dest = uVar16;
  return;
}

