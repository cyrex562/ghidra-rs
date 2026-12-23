
void sqlite3AlterRenameColumn(long *param_1,long param_2,undefined8 *param_3,undefined8 *param_4)

{
  byte bVar1;
  char *pcVar2;
  short sVar3;
  bool bVar4;
  int iVar5;
  uint uVar6;
  undefined8 *puVar7;
  ____u8 dest;
  char *pcVar8;
  long lVar9;
  long *plVar10;
  ulong uVar11;
  byte bVar12;
  byte *pbVar13;
  byte *pbVar14;
  long lVar15;
  long lVar16;
  undefined4 uVar17;
  ulong uVar18;
  undefined8 uVar19;
  ulong uVar20;
  undefined8 *puVar21;
  ____const_u8 src;
  
  lVar16 = *param_1;
  if (*(long *)(param_2 + 8) == 0) {
    puVar7 = (undefined8 *)(param_2 + 0x10);
  }
  else {
    lVar9 = -0x100000000;
    plVar10 = (long *)(*(long *)(lVar16 + 0x20) + 0x18);
    do {
      lVar15 = *plVar10;
      lVar9 = lVar9 + 0x100000000;
      plVar10 = plVar10 + 4;
    } while (lVar15 != *(long *)(param_2 + 8));
    puVar7 = (undefined8 *)(*(long *)(lVar16 + 0x20) + (lVar9 >> 0x1b));
  }
  puVar7 = (undefined8 *)sqlite3LocateTable(param_1,0,*(undefined8 *)(param_2 + 0x18),*puVar7);
  if ((puVar7 == (undefined8 *)0x0) || (iVar5 = isAlterableTable(param_1,puVar7), iVar5 != 0))
  goto LAB_0109d3a8;
  pcVar8 = "view";
  if (*(char *)((long)puVar7 + 0x3f) != '\x02') {
    pcVar8 = (char *)0x0;
  }
  pcVar2 = "virtual table";
  if (*(char *)((long)puVar7 + 0x3f) != '\x01') {
    pcVar2 = pcVar8;
  }
  if (pcVar2 != (char *)0x0) {
    sqlite3ErrorMsg(param_1,"cannot %s %s \"%s\"","rename columns of",pcVar2,*puVar7);
    goto LAB_0109d3a8;
  }
  if (puVar7[0xc] == 0) {
    uVar18 = 0xffff8000;
  }
  else {
    uVar18 = 0xffffffff;
    plVar10 = (long *)(*(long *)(lVar16 + 0x20) + 0x18);
    do {
      lVar9 = *plVar10;
      uVar18 = (ulong)((int)uVar18 + 1);
      plVar10 = plVar10 + 4;
    } while (lVar9 != puVar7[0xc]);
  }
  lVar9 = *param_1;
  uVar19 = *(undefined8 *)
            (*(long *)(lVar16 + 0x20) + (-(uVar18 >> 0x1f) & 0xffffffe000000000 | uVar18 << 5));
  if (((*(code **)(lVar9 + 0x1f0) != (code *)0x0) && (*(char *)(lVar9 + 0xc5) == '\0')) &&
     (*(char *)((long)param_1 + 0x10c) == '\0')) {
    uVar6 = (**(code **)(lVar9 + 0x1f0))
                      (*(undefined8 *)(lVar9 + 0x1f8),0x1a,uVar19,*puVar7,0,param_1[0x2a]);
    if (uVar6 == 1) {
      uVar17 = 0x17;
      pcVar8 = "not authorized";
    }
    else {
      if ((uVar6 & 0xfffffffd) == 0) {
        if ((param_3 == (undefined8 *)0x0) || (uVar6 != 0)) goto LAB_0109d3a8;
        goto LAB_0109d424;
      }
      uVar17 = 1;
      pcVar8 = "authorizer malfunction";
    }
    sqlite3ErrorMsg(param_1,pcVar8);
    *(undefined4 *)(param_1 + 3) = uVar17;
LAB_0109d3a8:
    sqlite3SrcListDelete(lVar16,param_2);
    return;
  }
  if (param_3 == (undefined8 *)0x0) goto LAB_0109d3a8;
LAB_0109d424:
  src = (____const_u8)*param_3;
  if (src == (____const_u8)0x0) goto LAB_0109d3a8;
  uVar20 = (ulong)*(uint *)(param_3 + 1);
  dest = (____u8)sqlite3DbMallocRawNN(lVar16,uVar20 + 1);
  if (dest == (____u8)0x0) goto LAB_0109d3a8;
  memcpyFast(dest,src,uVar20);
  dest[uVar20] = 0;
  bVar12 = *dest;
  if ((char)sqlite3CtypeMap[bVar12] < '\0') {
    uVar20 = 0;
    bVar1 = 0x5d;
    if (bVar12 != 0x5b) {
      bVar1 = bVar12;
    }
    uVar11 = 1;
    while( true ) {
      bVar12 = dest[(int)uVar11];
      if ((dest[(int)uVar11] == bVar1) &&
         (uVar11 = (long)(int)uVar11 + 1, bVar12 = bVar1, dest[uVar11] != bVar1)) break;
      dest[uVar20] = bVar12;
      uVar20 = uVar20 + 1;
      uVar11 = (ulong)((int)uVar11 + 1);
    }
    dest[uVar20 & 0xffffffff] = 0;
  }
  sVar3 = *(short *)((long)puVar7 + 0x36);
  if (0 < sVar3) {
    uVar20 = 0;
LAB_0109d4d0:
    pbVar13 = *(byte **)(puVar7[1] + uVar20 * 0x10);
    pbVar14 = dest;
    do {
      bVar12 = *pbVar13;
      if (bVar12 == *pbVar14) {
        if (bVar12 == 0) goto LAB_0109d558;
      }
      else if (sqlite3UpperToLower[bVar12] != sqlite3UpperToLower[*pbVar14]) goto LAB_0109d510;
      pbVar13 = pbVar13 + 1;
      pbVar14 = pbVar14 + 1;
    } while( true );
  }
  uVar20 = 0;
LAB_0109d558:
  if ((int)uVar20 == (int)sVar3) {
LAB_0109d560:
    sqlite3ErrorMsg(param_1,"no such column: \"%s\"",dest);
    puVar21 = (undefined8 *)0x0;
  }
  else {
    bVar4 = (int)uVar18 == 1;
    renameTestSchema(param_1,uVar19,bVar4,"",0);
    renameFixQuotes(param_1,uVar19,bVar4);
    plVar10 = param_1;
    if ((long *)param_1[0x14] != (long *)0x0) {
      plVar10 = (long *)param_1[0x14];
    }
    *(undefined1 *)((long)plVar10 + 0x21) = 1;
    puVar21 = (undefined8 *)sqlite3NameFromToken(lVar16,param_4);
    if (puVar21 != (undefined8 *)0x0) {
      bVar12 = sqlite3CtypeMap[*(byte *)*param_4];
      sqlite3NestedParse(param_1,
                         "UPDATE \"%w\".sqlite_master SET sql = sqlite_rename_column(sql, type, name, %Q, %Q, %d, %Q, %d, %d) WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\'  AND (type != \'index\' OR tbl_name = %Q)"
                         ,uVar19,uVar19,*puVar7,uVar20 & 0xffffffff,puVar21,bVar12 & 0x80,bVar4,
                         *puVar7);
      sqlite3NestedParse(param_1,
                         "UPDATE temp.sqlite_master SET sql = sqlite_rename_column(sql, type, name, %Q, %Q, %d, %Q, %d, 1) WHERE type IN (\'trigger\', \'view\')"
                         ,uVar19,*puVar7,uVar20 & 0xffffffff,puVar21,bVar12 & 0x80);
      renameReloadSchema(param_1,uVar18,1);
      renameTestSchema(param_1,uVar19,bVar4,"after rename",1);
    }
  }
  sqlite3SrcListDelete(lVar16,param_2);
  if (*(long *)(lVar16 + 0x2f8) == 0) {
    if (dest < *(____u8 *)(lVar16 + 0x1e8)) {
      if (dest < *(____u8 *)(lVar16 + 0x1d8)) {
        if (dest < *(____u8 *)(lVar16 + 0x1e0)) goto LAB_0109d6c4;
        uVar19 = *(undefined8 *)(lVar16 + 0x1c0);
        *(____u8 *)(lVar16 + 0x1c0) = dest;
      }
      else {
        uVar19 = *(undefined8 *)(lVar16 + 0x1d0);
        *(____u8 *)(lVar16 + 0x1d0) = dest;
      }
      *(undefined8 *)dest = uVar19;
    }
    else {
LAB_0109d6c4:
      if (sqlite3Config != 0) {
        iVar5 = (*DAT_01118580)(dest);
        sqlite3Stat = sqlite3Stat - iVar5;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(dest);
    }
  }
  else {
    measureAllocationSize(lVar16,dest);
  }
  if (puVar21 != (undefined8 *)0x0) {
    if (*(long *)(lVar16 + 0x2f8) != 0) {
      measureAllocationSize(lVar16,puVar21);
      return;
    }
    if (*(undefined8 **)(lVar16 + 0x1e8) <= puVar21) {
LAB_0109d7b4:
      if (sqlite3Config != 0) {
        iVar5 = (*DAT_01118580)(puVar21);
        sqlite3Stat = sqlite3Stat - iVar5;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
                    /* WARNING: Could not recover jumptable at 0x0109d818. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*DAT_01118570)(puVar21);
      return;
    }
    if (puVar21 < *(undefined8 **)(lVar16 + 0x1d8)) {
      if (puVar21 < *(undefined8 **)(lVar16 + 0x1e0)) goto LAB_0109d7b4;
      uVar19 = *(undefined8 *)(lVar16 + 0x1c0);
      *(undefined8 **)(lVar16 + 0x1c0) = puVar21;
    }
    else {
      uVar19 = *(undefined8 *)(lVar16 + 0x1d0);
      *(undefined8 **)(lVar16 + 0x1d0) = puVar21;
    }
    *puVar21 = uVar19;
  }
  return;
LAB_0109d510:
  uVar20 = uVar20 + 1;
  if (uVar20 == (long)sVar3) goto LAB_0109d560;
  goto LAB_0109d4d0;
}

