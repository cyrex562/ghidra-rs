
void sqlite3DropTable(long *param_1,long param_2,int param_3,int param_4)

{
  uint uVar1;
  long lVar2;
  byte *pbVar3;
  code *pcVar4;
  ushort uVar5;
  int iVar6;
  int iVar7;
  undefined8 *puVar8;
  char *pcVar9;
  long lVar10;
  long *plVar11;
  undefined8 uVar12;
  long *plVar13;
  undefined8 uVar14;
  byte *pbVar15;
  undefined8 *puVar16;
  long lVar17;
  long lVar18;
  uint uVar19;
  char cVar20;
  uint uVar21;
  byte *pbVar22;
  byte *pbVar23;
  uint uVar24;
  uint uVar25;
  bool bVar26;
  long local_58;
  
  lVar2 = *param_1;
  if ((*(char *)(lVar2 + 99) != '\0') || (iVar6 = sqlite3ReadSchema(), iVar6 != 0))
  goto LAB_004a76cf;
  if (param_4 == 0) {
    puVar8 = (undefined8 *)sqlite3LocateTableItem(param_1,param_3,param_2 + 8);
    if (puVar8 == (undefined8 *)0x0) goto LAB_004a76cf;
  }
  else {
    *(char *)(lVar2 + 0x67) = *(char *)(lVar2 + 0x67) + '\x01';
    puVar8 = (undefined8 *)sqlite3LocateTableItem(param_1,param_3,param_2 + 8);
    *(char *)(lVar2 + 0x67) = *(char *)(lVar2 + 0x67) + -1;
    if (puVar8 == (undefined8 *)0x0) {
      sqlite3CodeVerifyNamedSchema(param_1,*(undefined8 *)(param_2 + 0x10));
      sqlite3ForceNotReadOnly(param_1);
      goto LAB_004a76cf;
    }
  }
  lVar10 = puVar8[0xc];
  if (lVar10 == 0) {
    if (*(char *)((long)puVar8 + 0x3f) == '\x01') {
      iVar6 = sqlite3ViewGetColumnNames(param_1,puVar8);
      if (iVar6 != 0) goto LAB_004a76cf;
      lVar18 = -0x100000;
      iVar6 = -0x8000;
      puVar16 = (undefined8 *)(*(long *)(lVar2 + 0x20) + -0x100000);
      goto LAB_004a7788;
    }
    lVar18 = -0x100000;
    iVar6 = -0x8000;
    puVar16 = (undefined8 *)(*(long *)(lVar2 + 0x20) + -0x100000);
    pcVar9 = "sqlite_master";
  }
  else {
    puVar16 = *(undefined8 **)(lVar2 + 0x20);
    if (lVar10 == puVar16[3]) {
      if (*(char *)((long)puVar8 + 0x3f) == '\x01') {
        iVar6 = sqlite3ViewGetColumnNames(param_1,puVar8);
        if (iVar6 != 0) goto LAB_004a76cf;
        puVar16 = *(undefined8 **)(lVar2 + 0x20);
        lVar18 = 0;
        iVar6 = 0;
      }
      else {
        lVar18 = 0;
        iVar6 = 0;
      }
    }
    else {
      iVar6 = 0;
      lVar17 = 0x20;
      do {
        lVar18 = lVar17;
        iVar6 = iVar6 + 1;
        lVar17 = lVar18 + 0x20;
      } while (lVar10 != *(long *)((long)puVar16 + lVar18 + 0x18));
      if (*(char *)((long)puVar8 + 0x3f) == '\x01') {
        iVar7 = sqlite3ViewGetColumnNames(param_1,puVar8);
        if (iVar7 != 0) goto LAB_004a76cf;
        puVar16 = *(undefined8 **)(lVar2 + 0x20);
      }
      if (iVar6 == 1) {
        puVar16 = puVar16 + 4;
        lVar18 = 0x20;
        pcVar9 = "sqlite_temp_master";
        goto LAB_004a778f;
      }
      puVar16 = (undefined8 *)((long)puVar16 + lVar18);
    }
LAB_004a7788:
    pcVar9 = "sqlite_master";
  }
LAB_004a778f:
  uVar12 = *puVar16;
  iVar7 = sqlite3AuthCheck(param_1,9,pcVar9,0,uVar12);
  if (iVar7 != 0) goto LAB_004a76cf;
  if (param_3 == 0) {
    if (*(char *)((long)puVar8 + 0x3f) == '\x01') {
      plVar13 = (long *)puVar8[10];
      while( true ) {
        if (plVar13 == (long *)0x0) {
                    /* WARNING: Does not return */
          pcVar4 = (code *)invalidInstructionException();
          (*pcVar4)();
        }
        if (lVar2 == *plVar13) break;
        plVar13 = (long *)plVar13[5];
      }
      cVar20 = '\x1e';
      uVar14 = *(undefined8 *)(plVar13[1] + 8);
    }
    else {
      uVar14 = 0;
      cVar20 = (iVar6 == 1) * '\x02' + '\v';
    }
  }
  else {
    uVar14 = 0;
    cVar20 = (iVar6 != 1) * '\x02' + '\x0f';
  }
  iVar7 = sqlite3AuthCheck(param_1,cVar20,*puVar8,uVar14,uVar12);
  if ((iVar7 != 0) || (iVar7 = sqlite3AuthCheck(param_1,9,*puVar8,0,uVar12), iVar7 != 0))
  goto LAB_004a76cf;
  pbVar3 = (byte *)*puVar8;
  if (pbVar3 == (byte *)0x0) {
LAB_004a7945:
    if (((((((*(uint *)(puVar8 + 6) & 0x1000) != 0) && ((*(byte *)(lVar2 + 0x33) & 0x10) != 0)) &&
          (*(long *)(lVar2 + 0x230) == 0)) && (*(int *)(lVar2 + 0xdc) == 0)) &&
        ((*(int *)(lVar2 + 0x214) < 1 || (*(long *)(lVar2 + 0x238) != 0)))) ||
       ((*(uint *)(puVar8 + 6) & 0x8000) != 0)) {
LAB_004a7e8c:
      sqlite3ErrorMsg(param_1,"table %s may not be dropped");
      goto LAB_004a76cf;
    }
  }
  else {
    pbVar15 = pbVar3 + 7;
    pcVar9 = "sqlite_";
    pbVar22 = pbVar3;
    do {
      if ((*pbVar22 == 0) || (sqlite3UpperToLower[*pbVar22] != sqlite3UpperToLower[(byte)*pcVar9]))
      {
        if (sqlite3UpperToLower[*pbVar22] != sqlite3UpperToLower[(byte)*pcVar9]) goto LAB_004a7945;
        break;
      }
      pbVar22 = pbVar22 + 1;
      pcVar9 = pcVar9 + 1;
    } while (pbVar15 != pbVar22);
    iVar7 = 3;
    pbVar23 = &DAT_004b842e;
    pbVar22 = pbVar15;
    do {
      if ((*pbVar22 == 0) || (sqlite3UpperToLower[*pbVar22] != sqlite3UpperToLower[*pbVar23])) {
        if (sqlite3UpperToLower[*pbVar22] != sqlite3UpperToLower[*pbVar23]) {
          pcVar9 = "parameters";
          goto LAB_004a7e70;
        }
        break;
      }
      pbVar22 = pbVar22 + 1;
      pbVar23 = pbVar23 + 1;
      bVar26 = iVar7 != 0;
      iVar7 = iVar7 + -1;
    } while (bVar26);
  }
  goto LAB_004a7979;
  while( true ) {
    pbVar15 = pbVar15 + 1;
    pcVar9 = pcVar9 + 1;
    if (pbVar15 == pbVar3 + 0x11) break;
LAB_004a7e70:
    if ((*pbVar15 == 0) || (sqlite3UpperToLower[*pbVar15] != sqlite3UpperToLower[(byte)*pcVar9])) {
      if (sqlite3UpperToLower[*pbVar15] != sqlite3UpperToLower[(byte)*pcVar9]) goto LAB_004a7e8c;
      break;
    }
  }
LAB_004a7979:
  if (param_3 == 0) {
    if (*(char *)((long)puVar8 + 0x3f) == '\x02') {
      sqlite3ErrorMsg(param_1,"use DROP VIEW to delete view %s");
      goto LAB_004a76cf;
    }
    if (param_1[2] == 0) goto LAB_004a7dc5;
    sqlite3BeginWriteOperation(param_1,1,iVar6);
LAB_004a7ccd:
    sqlite3ClearStatTables(param_1,iVar6,&DAT_004b82fe,*puVar8);
    local_58 = *param_1;
    if (((*(byte *)(local_58 + 0x31) & 0x40) != 0) && (*(char *)((long)puVar8 + 0x3f) == '\0')) {
      lVar10 = param_1[2];
      if (lVar10 == 0) {
        if ((param_1[0x14] == 0) && ((*(byte *)(local_58 + 0x5c) & 8) == 0)) {
          *(undefined1 *)((long)param_1 + 0x23) = 1;
        }
        lVar10 = sqlite3VdbeCreate(param_1);
      }
      lVar17 = findElementWithHash(puVar8[0xc] + 0x50,*puVar8,0);
      if (*(long *)(lVar17 + 0x10) == 0) {
        for (lVar17 = puVar8[9]; lVar17 != 0; lVar17 = *(long *)(lVar17 + 8)) {
          if ((*(char *)(lVar17 + 0x2c) != '\0') || ((*(byte *)(local_58 + 0x32) & 8) != 0)) {
            uVar25 = *(int *)((long)param_1 + 0x44) - 1;
            *(uint *)((long)param_1 + 0x44) = uVar25;
            sqlite3VdbeAddOp3(lVar10,0x30,1,uVar25,0);
            *(undefined1 *)((long)param_1 + 199) = 1;
            uVar12 = sqlite3SrcListDup(local_58,param_2,0);
            sqlite3DeleteFrom_constprop_0(param_1,uVar12,0);
            *(undefined1 *)((long)param_1 + 199) = 0;
            if ((*(byte *)(local_58 + 0x32) & 8) != 0) goto LAB_004a818c;
            goto LAB_004a81e9;
          }
        }
      }
      else {
        *(undefined1 *)((long)param_1 + 199) = 1;
        uVar12 = sqlite3SrcListDup(local_58,param_2,0);
        sqlite3DeleteFrom_constprop_0(param_1,uVar12,0);
        *(undefined1 *)((long)param_1 + 199) = 0;
        uVar25 = 0;
        if ((*(byte *)(local_58 + 0x32) & 8) == 0) {
LAB_004a81e9:
          sqlite3VdbeAddOp3(lVar10,0x30,0,*(int *)(lVar10 + 0x98) + 2,0);
          sqlite3HaltConstraint(param_1,0x313,2,0,0xffffffff,4);
LAB_004a818c:
          if (uVar25 != 0) {
            lVar17 = *(long *)(lVar10 + 0x18);
            if (*(int *)(lVar17 + 0x44) + *(int *)(lVar17 + 0x48) < 0) {
              resizeResolveLabel(lVar17,lVar10);
              local_58 = *param_1;
              goto LAB_004a79b8;
            }
            *(undefined4 *)(*(long *)(lVar17 + 0x50) + (long)(int)~uVar25 * 4) =
                 *(undefined4 *)(lVar10 + 0x98);
          }
        }
      }
LAB_004a7d99:
      local_58 = *param_1;
    }
  }
  else {
    if (*(char *)((long)puVar8 + 0x3f) != '\x02') {
      sqlite3ErrorMsg(param_1,"use DROP TABLE to delete table %s");
      goto LAB_004a76cf;
    }
    if (param_1[2] == 0) {
LAB_004a7dc5:
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
        *(undefined1 *)((long)param_1 + 0x23) = 1;
      }
      lVar10 = sqlite3VdbeCreate(param_1);
      if (lVar10 == 0) goto LAB_004a76cf;
      sqlite3BeginWriteOperation(param_1,1,iVar6);
      if (param_3 == 0) goto LAB_004a7ccd;
      goto LAB_004a7d99;
    }
    sqlite3BeginWriteOperation(param_1,1,iVar6);
    local_58 = *param_1;
  }
LAB_004a79b8:
  plVar13 = (long *)param_1[2];
  puVar16 = (undefined8 *)(*(long *)(local_58 + 0x20) + lVar18);
  if (plVar13 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(local_58 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar13 = (long *)sqlite3VdbeCreate(param_1);
  }
  sqlite3BeginWriteOperation(param_1,1,iVar6);
  if (*(char *)((long)puVar8 + 0x3f) == '\x01') {
    iVar7 = (int)plVar13[0x13];
    lVar10 = (long)iVar7;
    if (iVar7 < *(int *)((long)plVar13 + 0x9c)) {
      *(int *)(plVar13 + 0x13) = iVar7 + 1;
      lVar17 = plVar13[0x12];
      *(undefined8 *)(lVar17 + lVar10 * 0x18) = 0xa8;
      *(undefined8 *)(lVar17 + 8 + lVar10 * 0x18) = 0;
      *(undefined8 *)(lVar17 + 0x10 + lVar10 * 0x18) = 0;
    }
    else {
      growOp3(plVar13,0xa8,0,0,0);
    }
  }
  lVar10 = sqlite3TriggerList_isra_0(*param_1,*(undefined1 *)((long)param_1 + 199),puVar8);
  if (lVar10 != 0) {
    do {
      sqlite3DropTriggerPtr(param_1,lVar10);
      lVar10 = *(long *)(lVar10 + 0x40);
    } while (lVar10 != 0);
  }
  if ((*(byte *)(puVar8 + 6) & 8) != 0) {
    sqlite3NestedParse(param_1,"DELETE FROM %Q.sqlite_sequence WHERE name=%Q",*puVar16,*puVar8);
  }
  sqlite3NestedParse(param_1,"DELETE FROM %Q.sqlite_master WHERE tbl_name=%Q and type!=\'trigger\'",
                     *puVar16,*puVar8);
  if (param_3 == 0) {
    if (*(char *)((long)puVar8 + 0x3f) != '\x01') {
      uVar25 = *(uint *)(puVar8 + 5);
      uVar19 = 0;
      while( true ) {
        uVar24 = uVar19 - 1;
        lVar10 = puVar8[2];
        uVar19 = uVar25;
        if (uVar25 <= uVar24) goto joined_r0x004a7fb5;
        if (lVar10 == 0) break;
        uVar19 = 0;
        do {
          uVar1 = *(uint *)(lVar10 + 0x58);
          lVar10 = *(long *)(lVar10 + 0x28);
          uVar21 = uVar1;
          if (uVar1 <= uVar19) {
            uVar21 = uVar19;
          }
          if (uVar1 <= uVar24) {
            uVar19 = uVar21;
          }
joined_r0x004a7fb5:
        } while (lVar10 != 0);
        if (uVar19 == 0) break;
        lVar10 = puVar8[0xc];
        if (lVar10 == 0) {
          iVar7 = -0x8000;
        }
        else if (*(long *)(*(long *)(*param_1 + 0x20) + 0x18) == lVar10) {
          iVar7 = 0;
        }
        else {
          iVar7 = 0;
          plVar11 = (long *)(*(long *)(*param_1 + 0x20) + 0x38);
          do {
            iVar7 = iVar7 + 1;
            lVar17 = *plVar11;
            plVar11 = plVar11 + 4;
          } while (lVar10 != lVar17);
        }
        destroyRootPage(param_1,uVar19,iVar7);
      }
      goto LAB_004a7c8e;
    }
LAB_004a7a96:
    sqlite3VdbeAddOp4(plVar13,0xaa,iVar6,0,0,*puVar8,0);
    plVar11 = (long *)param_1[0x14];
    if ((long *)param_1[0x14] == (long *)0x0) {
      plVar11 = param_1;
    }
    *(undefined1 *)((long)plVar11 + 0x21) = 1;
  }
  else {
LAB_004a7c8e:
    if (*(char *)((long)puVar8 + 0x3f) == '\x01') goto LAB_004a7a96;
  }
  uVar12 = *puVar8;
  iVar7 = (int)plVar13[0x13];
  if (iVar7 < *(int *)((long)plVar13 + 0x9c)) {
    *(int *)(plVar13 + 0x13) = iVar7 + 1;
    lVar17 = (long)iVar7;
    lVar10 = plVar13[0x12];
    *(int *)(lVar10 + 4 + lVar17 * 0x18) = iVar6;
    *(undefined8 *)(lVar10 + 8 + lVar17 * 0x18) = 0;
    *(undefined8 *)(lVar10 + 0x10 + lVar17 * 0x18) = 0;
    *(undefined4 *)(lVar10 + lVar17 * 0x18) = 0x95;
  }
  else {
    iVar7 = growOp3(plVar13,0x95,iVar6,0,0);
  }
  if (*(char *)(*plVar13 + 99) == '\0') {
    if (iVar7 < 0) {
      iVar7 = (int)plVar13[0x13] + -1;
    }
    vdbeChangeP4Full(plVar13,plVar13[0x12] + (long)iVar7 * 0x18,uVar12,0);
  }
  sqlite3VdbeAddOp3(param_1[2],0x62,iVar6,1,
                    **(int **)(*(long *)(*param_1 + 0x20) + 0x18 + lVar18) + 1);
  lVar10 = *(long *)(*(long *)(local_58 + 0x20) + 0x18 + lVar18);
  uVar5 = *(ushort *)(lVar10 + 0x72);
  if ((uVar5 & 2) != 0) {
    plVar13 = *(long **)(lVar10 + 0x10);
    if (plVar13 != (long *)0x0) {
      do {
        if (*(char *)(plVar13[2] + 0x3f) == '\x02') {
          sqlite3DeleteColumnNames(local_58);
        }
        plVar13 = (long *)*plVar13;
      } while (plVar13 != (long *)0x0);
      lVar10 = *(long *)(*(long *)(local_58 + 0x20) + 0x18 + lVar18);
      uVar5 = *(ushort *)(lVar10 + 0x72);
    }
    *(ushort *)(lVar10 + 0x72) = uVar5 & 0xfffd;
  }
LAB_004a76cf:
  sqlite3SrcListDelete(lVar2,param_2);
  return;
}

