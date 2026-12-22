
void sqlite3AlterFinishAddColumn(long *param_1,undefined8 *param_2)

{
  ushort uVar1;
  long lVar2;
  long *plVar3;
  undefined8 uVar4;
  int *piVar5;
  undefined8 *puVar6;
  byte bVar7;
  int iVar8;
  uint uVar9;
  long lVar10;
  undefined8 *puVar11;
  byte *pbVar12;
  byte *pbVar13;
  byte *pbVar14;
  long *plVar15;
  long lVar16;
  char *pcVar17;
  int iVar18;
  long lVar19;
  long in_FS_OFFSET;
  long local_50;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (((int)param_1[6] == 0) && (lVar2 = *param_1, *(char *)(lVar2 + 99) == '\0')) {
    plVar3 = (long *)param_1[0x27];
    puVar11 = *(undefined8 **)(lVar2 + 0x20);
    lVar10 = plVar3[0xc];
    if (lVar10 == 0) {
      local_50 = -0x100000;
      puVar11 = puVar11 + -0x20000;
      iVar18 = -0x8000;
    }
    else if (lVar10 == puVar11[3]) {
      local_50 = 0;
      iVar18 = 0;
    }
    else {
      lVar16 = 1;
      puVar6 = puVar11;
      do {
        local_50 = lVar16;
        puVar11 = puVar6 + 4;
        plVar15 = puVar6 + 7;
        lVar16 = local_50 + 1;
        puVar6 = puVar11;
      } while (lVar10 != *plVar15);
      iVar18 = (int)local_50;
      local_50 = local_50 << 5;
    }
    uVar4 = *puVar11;
    lVar16 = ((long)*(short *)((long)plVar3 + 0x36) + -1) * 0x10 + plVar3[1];
    lVar10 = *plVar3 + 0x10;
    uVar1 = *(ushort *)(lVar16 + 0xc);
    if ((uVar1 == 0) || (*(char *)((long)plVar3 + 0x3f) != '\0')) {
LAB_004acc90:
      lVar19 = 0;
    }
    else {
      piVar5 = (int *)plVar3[10];
      lVar19 = 0;
      if (piVar5 != (int *)0x0) {
        if (*piVar5 < (int)(uint)uVar1) goto LAB_004acc90;
        lVar19 = *(long *)(piVar5 + (long)(int)(uVar1 - 1) * 6 + 2);
      }
    }
    puVar11 = (undefined8 *)sqlite3FindTable(lVar2,lVar10,uVar4);
    iVar8 = sqlite3AuthCheck(param_1,0x1a,uVar4,*puVar11,0);
    if (iVar8 == 0) {
      uVar1 = *(ushort *)(lVar16 + 0xe);
      if ((uVar1 & 1) != 0) {
        if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
          pcVar17 = "Cannot add a PRIMARY KEY column";
LAB_004acc73:
          sqlite3ErrorMsg(param_1,pcVar17);
          return;
        }
        goto LAB_004acdea;
      }
      if (plVar3[2] != 0) {
        if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
          pcVar17 = "Cannot add a UNIQUE column";
          goto LAB_004acc73;
        }
        goto LAB_004acdea;
      }
      if ((uVar1 & 0x60) == 0) {
        if ((lVar19 == 0) || (**(char **)(lVar19 + 0x10) == 'x')) {
          if ((*(byte *)(lVar16 + 8) & 0xf) != 0) {
            sqlite3NestedParse(param_1,"SELECT raise(ABORT,%Q) FROM \"%w\".\"%w\"",
                               "Cannot add a NOT NULL column with default value NULL",uVar4,lVar10);
          }
        }
        else {
          if (((*(byte *)(lVar2 + 0x31) & 0x40) != 0) && (plVar3[9] != 0)) {
            sqlite3NestedParse(param_1,"SELECT raise(ABORT,%Q) FROM \"%w\".\"%w\"",
                               "Cannot add a REFERENCES column with non-NULL default value",uVar4,
                               lVar10);
          }
          local_48 = 0;
          iVar8 = valueFromExpr_constprop_0(lVar2,lVar19,1,0x41,&local_48);
          if (iVar8 != 0) goto LAB_004acc30;
          if ((local_48 != 0) ||
             (sqlite3NestedParse(param_1,"SELECT raise(ABORT,%Q) FROM \"%w\".\"%w\"",
                                 "Cannot add a column with non-constant default",uVar4,lVar10),
             local_48 != 0)) {
            sqlite3ValueFree_part_0();
          }
        }
      }
      else if ((uVar1 & 0x40) != 0) {
        sqlite3NestedParse(param_1,"SELECT raise(ABORT,%Q) FROM \"%w\".\"%w\"",
                           "cannot add a STORED column",uVar4,lVar10);
      }
      pbVar12 = (byte *)sqlite3DbStrNDup(lVar2,*param_2,*(undefined4 *)(param_2 + 1));
      if (pbVar12 != (byte *)0x0) {
        pbVar13 = pbVar12 + (*(int *)(param_2 + 1) - 1);
        if (pbVar12 < pbVar13) {
          do {
            if ((*pbVar13 != 0x3b) && ((sqlite3CtypeMap[*pbVar13] & 1) == 0)) break;
            pbVar14 = pbVar13 + -1;
            *pbVar13 = 0;
            pbVar13 = pbVar14;
          } while (pbVar12 != pbVar14);
        }
        sqlite3NestedParse(param_1,
                           "UPDATE \"%w\".sqlite_master SET sql = printf(\'%%.%ds, \',sql) || %Q || substr(sql,1+length(printf(\'%%.%ds\',sql))) WHERE type = \'table\' AND name = %Q"
                           ,uVar4,(int)plVar3[8],pbVar12,(int)plVar3[8],lVar10);
        sqlite3DbFreeNN(lVar2,pbVar12);
      }
      plVar15 = (long *)param_1[2];
      if (plVar15 == (long *)0x0) {
        if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
          *(undefined1 *)((long)param_1 + 0x23) = 1;
        }
        plVar15 = (long *)sqlite3VdbeCreate(param_1);
        if (plVar15 == (long *)0x0) goto LAB_004acc30;
      }
      if (*(char *)((long)param_1 + 0x1f) == '\0') {
        iVar8 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar8;
      }
      else {
        bVar7 = *(char *)((long)param_1 + 0x1f) - 1;
        *(byte *)((long)param_1 + 0x1f) = bVar7;
        iVar8 = *(int *)((long)param_1 + (ulong)bVar7 * 4 + 200);
      }
      sqlite3VdbeAddOp3(plVar15,0x61,iVar18,iVar8,2);
      uVar9 = 1 << ((byte)iVar18 & 0x1f);
      *(uint *)(plVar15 + 0x1a) = *(uint *)(plVar15 + 0x1a) | uVar9;
      if ((iVar18 != 1) &&
         (*(char *)(*(long *)(*(long *)(*plVar15 + 0x20) + 8 + local_50) + 0x11) != '\0')) {
        *(uint *)((long)plVar15 + 0xd4) = *(uint *)((long)plVar15 + 0xd4) | uVar9;
      }
      sqlite3VdbeAddOp3(plVar15,0x54,iVar8,0xfffffffe,0);
      sqlite3VdbeAddOp3(plVar15,0x31,iVar8,(int)plVar15[0x13] + 2,0);
      sqlite3VdbeAddOp3(plVar15,0x62,iVar18,2,3);
      if (iVar8 != 0) {
        bVar7 = *(byte *)((long)param_1 + 0x1f);
        if (bVar7 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar7 + 1;
          *(int *)((long)param_1 + (ulong)bVar7 * 4 + 200) = iVar8;
        }
      }
      if (param_1[2] != 0) {
        renameReloadSchema_part_0(param_1,iVar18,3);
      }
      if ((plVar3[4] != 0) ||
         (((*(byte *)(lVar16 + 8) & 0xf) != 0 && ((*(byte *)(lVar16 + 0xe) & 0x60) != 0)))) {
        if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
          sqlite3NestedParse(param_1,
                             "SELECT CASE WHEN quick_check GLOB \'CHECK*\' THEN raise(ABORT,\'CHECK constraint failed\') ELSE raise(ABORT,\'NOT NULL constraint failed\') END  FROM pragma_quick_check(\"%w\",\"%w\") WHERE quick_check GLOB \'CHECK*\' OR quick_check GLOB \'NULL*\'"
                             ,lVar10,uVar4);
          return;
        }
        goto LAB_004acdea;
      }
    }
  }
LAB_004acc30:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_004acdea:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

