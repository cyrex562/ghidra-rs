
ulong sqlite3ViewGetColumnNames(long *param_1,undefined8 *param_2)

{
  uint *puVar1;
  undefined4 uVar2;
  uint uVar3;
  byte bVar4;
  undefined1 uVar5;
  char cVar6;
  uint uVar7;
  undefined8 *puVar8;
  int iVar9;
  long lVar10;
  long lVar11;
  byte *pbVar12;
  undefined2 uVar13;
  long *plVar14;
  undefined8 uVar15;
  undefined1 *puVar16;
  long lVar17;
  uint uVar18;
  ulong uVar19;
  byte *pbVar20;
  byte *pbVar21;
  long lVar22;
  short *psVar23;
  undefined8 *local_48;
  
  lVar22 = *param_1;
  if (*(char *)((long)param_2 + 0x3f) != '\x01') {
    psVar23 = (short *)((long)param_2 + 0x36);
    if (0 < *psVar23) {
      return 0;
    }
    if (*psVar23 < 0) {
      sqlite3ErrorMsg(param_1,"view %s is circularly defined",*param_2);
      return 1;
    }
    lVar10 = sqlite3SelectDup(lVar22,param_2[8],0);
    if (lVar10 == 0) {
      uVar19 = 1;
    }
    else {
      uVar15 = *(undefined8 *)(lVar10 + 0x28);
      uVar5 = *(undefined1 *)((long)param_1 + 0x10c);
      uVar2 = *(undefined4 *)((long)param_1 + 0x34);
      *(undefined1 *)((long)param_1 + 0x10c) = 0;
      sqlite3SrcListAssignCursors(param_1,uVar15);
      iVar9 = *(int *)(lVar22 + 0x198);
      uVar15 = *(undefined8 *)(lVar22 + 0x1f0);
      *(undefined2 *)(lVar22 + 0x19c) = 0;
      *psVar23 = -1;
      *(int *)(lVar22 + 0x198) = iVar9 + 1;
      *(undefined8 *)(lVar22 + 0x1f0) = 0;
      lVar11 = sqlite3ResultSetOfSelect(param_1,lVar10,0x40);
      *(undefined8 *)(lVar22 + 0x1f0) = uVar15;
      *(undefined4 *)((long)param_1 + 0x34) = uVar2;
      if (lVar11 == 0) {
        *(undefined4 *)((long)param_2 + 0x36) = 0;
        uVar19 = 1;
      }
      else {
        if (param_2[4] == 0) {
          uVar18 = *(uint *)(lVar11 + 0x30);
          uVar3 = *(uint *)(param_2 + 6);
          uVar15 = *(undefined8 *)(lVar11 + 8);
          *(undefined2 *)((long)param_2 + 0x36) = *(undefined2 *)(lVar11 + 0x36);
          param_2[1] = uVar15;
          *(undefined2 *)(lVar11 + 0x36) = 0;
          *(uint *)(param_2 + 6) = uVar3 | uVar18 & 0x62;
          *(undefined8 *)(lVar11 + 8) = 0;
        }
        else {
          sqlite3ColumnsFromExprList(param_1,param_2[4],psVar23,param_2 + 1);
          if (((*(char *)(lVar22 + 99) == '\0') && ((int)param_1[6] == 0)) &&
             (**(int **)(lVar10 + 0x20) == (int)*psVar23)) {
            sqlite3SelectAddColumnTypeAndCollation(param_1,param_2,lVar10,0x40);
          }
        }
        lVar17 = *(long *)(lVar22 + 0x2f8);
        *(undefined2 *)(param_2 + 7) = *(undefined2 *)((long)param_2 + 0x36);
        if ((lVar17 != 0) ||
           (iVar9 = *(int *)(lVar11 + 0x2c) + -1, *(int *)(lVar11 + 0x2c) = iVar9, iVar9 == 0)) {
          deleteTable(lVar22,lVar11);
        }
        uVar19 = 0;
      }
      clearSelect(lVar22,lVar10,1);
      iVar9 = *(int *)(lVar22 + 0x198) + -1;
      *(int *)(lVar22 + 0x198) = iVar9;
      if (iVar9 == 0) {
        uVar13 = *(undefined2 *)(lVar22 + 0x19e);
      }
      else {
        uVar13 = 0;
      }
      *(undefined2 *)(lVar22 + 0x19c) = uVar13;
      *(undefined1 *)((long)param_1 + 0x10c) = uVar5;
    }
    cVar6 = *(char *)(lVar22 + 99);
    *(ushort *)(param_2[0xc] + 0x72) = *(ushort *)(param_2[0xc] + 0x72) | 2;
    if (cVar6 == '\0') {
      return uVar19;
    }
    sqlite3DeleteColumnNames(lVar22,param_2);
    return uVar19;
  }
  *(int *)(lVar22 + 0x48) = *(int *)(lVar22 + 0x48) + 1;
  for (plVar14 = (long *)param_2[10]; plVar14 != (long *)0x0; plVar14 = (long *)plVar14[5]) {
    if (*plVar14 == lVar22) {
      uVar19 = 0;
      goto LAB_010b20c8;
    }
  }
  puVar1 = (uint *)(lVar22 + 0x218);
  pbVar12 = *(byte **)param_2[9];
  if (*(long *)(lVar22 + 0x228) == 0) {
    uVar18 = *(uint *)(lVar22 + 0x21c);
  }
  else {
    bVar4 = *pbVar12;
    if (bVar4 == 0) {
      uVar18 = 0;
    }
    else {
      uVar18 = 0;
      pbVar20 = pbVar12;
      do {
        pbVar20 = pbVar20 + 1;
        uVar19 = (ulong)bVar4;
        bVar4 = *pbVar20;
        uVar18 = (uVar18 + (byte)sqlite3UpperToLower[uVar19]) * -0x61c8864f;
      } while (bVar4 != 0);
    }
    uVar3 = *puVar1;
    uVar7 = 0;
    if (uVar3 != 0) {
      uVar7 = uVar18 / uVar3;
    }
    puVar1 = (uint *)(*(long *)(lVar22 + 0x228) + (ulong)(uVar18 - uVar7 * uVar3) * 0x10);
    uVar18 = *puVar1;
  }
  if (uVar18 != 0) {
    puVar16 = (undefined1 *)(puVar1 + 2);
LAB_010b1fdc:
    puVar16 = *(undefined1 **)puVar16;
    uVar18 = uVar18 - 1;
    pbVar20 = *(byte **)((long)puVar16 + 0x18);
    pbVar21 = pbVar12;
    do {
      bVar4 = *pbVar20;
      if (bVar4 == *pbVar21) {
        if (bVar4 == 0) goto LAB_010b1f28;
      }
      else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar21]) goto LAB_010b2020;
      pbVar20 = pbVar20 + 1;
      pbVar21 = pbVar21 + 1;
    } while( true );
  }
  puVar16 = findElementWithHash_nullElement;
LAB_010b1f28:
  plVar14 = *(long **)((long)puVar16 + 0x10);
  if (plVar14 == (long *)0x0) {
    sqlite3ErrorMsg(param_1,"no such module: %s");
    uVar19 = 1;
    goto LAB_010b20c8;
  }
  local_48 = (undefined8 *)0x0;
  uVar19 = vtabCallConstructor(lVar22,param_2,plVar14,*(undefined8 *)(*plVar14 + 0x10),&local_48);
  puVar8 = local_48;
  iVar9 = (int)uVar19;
  if (iVar9 != 0) {
    uVar19 = uVar19 & 0xffffffff;
    sqlite3ErrorMsg(param_1,"%s",local_48);
    *(int *)(param_1 + 3) = iVar9;
  }
  if (puVar8 == (undefined8 *)0x0) goto LAB_010b20c8;
  if (lVar22 == 0) {
LAB_010b2074:
    if (sqlite3Config != 0) {
      iVar9 = (*DAT_01118580)(puVar8);
      sqlite3Stat = sqlite3Stat - iVar9;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar8);
  }
  else {
    if (*(long *)(lVar22 + 0x2f8) == 0) {
      if (puVar8 < *(undefined8 **)(lVar22 + 0x1e8)) {
        if (*(undefined8 **)(lVar22 + 0x1d8) <= puVar8) {
          uVar15 = *(undefined8 *)(lVar22 + 0x1d0);
          *(undefined8 **)(lVar22 + 0x1d0) = puVar8;
          *puVar8 = uVar15;
          goto LAB_010b20c8;
        }
        if (*(undefined8 **)(lVar22 + 0x1e0) <= puVar8) {
          uVar15 = *(undefined8 *)(lVar22 + 0x1c0);
          *(undefined8 **)(lVar22 + 0x1c0) = puVar8;
          *puVar8 = uVar15;
          goto LAB_010b20c8;
        }
      }
      goto LAB_010b2074;
    }
    measureAllocationSize(lVar22,puVar8);
  }
  uVar19 = uVar19 & 0xffffffff;
LAB_010b20c8:
  *(int *)(lVar22 + 0x48) = *(int *)(lVar22 + 0x48) + -1;
  return uVar19;
LAB_010b2020:
  if (uVar18 == 0) goto code_r0x010b2024;
  goto LAB_010b1fdc;
code_r0x010b2024:
  puVar16 = findElementWithHash_nullElement;
  goto LAB_010b1f28;
}

