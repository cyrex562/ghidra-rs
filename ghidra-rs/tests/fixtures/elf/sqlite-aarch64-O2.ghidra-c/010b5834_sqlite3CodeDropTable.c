
void sqlite3CodeDropTable(long *param_1,undefined8 *param_2,uint param_3,int param_4)

{
  undefined8 *puVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  char cVar5;
  byte bVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  long lVar10;
  undefined4 *puVar11;
  ushort uVar12;
  undefined1 *puVar13;
  long lVar14;
  long *plVar15;
  long lVar16;
  undefined8 uVar17;
  byte *pbVar18;
  byte *pbVar19;
  long lVar20;
  long *plVar21;
  uint uVar22;
  long lVar23;
  long lVar24;
  long lVar25;
  
  lVar20 = *param_1;
  plVar21 = (long *)param_1[2];
  lVar25 = *(long *)(lVar20 + 0x20);
  if (plVar21 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(lVar20 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar21 = (long *)sqlite3VdbeCreate(param_1);
  }
  uVar7 = 1 << (ulong)(param_3 & 0x1f);
  plVar15 = param_1;
  if ((long *)param_1[0x14] != (long *)0x0) {
    plVar15 = (long *)param_1[0x14];
  }
  if (((*(uint *)((long)plVar15 + 0x74) & uVar7) == 0) &&
     (*(uint *)((long)plVar15 + 0x74) = *(uint *)((long)plVar15 + 0x74) | uVar7, param_3 == 1)) {
    sqlite3OpenTempDatabase(plVar15);
  }
  lVar24 = (long)(int)param_3;
  cVar5 = *(char *)((long)param_2 + 0x3f);
  *(uint *)(plVar15 + 0xe) = *(uint *)(plVar15 + 0xe) | uVar7;
  *(byte *)(plVar15 + 4) = *(byte *)(plVar15 + 4) | 1;
  if (cVar5 == '\x01') {
    iVar9 = (int)plVar21[0x13];
    if (iVar9 < *(int *)((long)plVar21 + 0x9c)) {
      puVar13 = (undefined1 *)(plVar21[0x12] + (long)iVar9 * 0x18);
      *(int *)(plVar21 + 0x13) = iVar9 + 1;
      *puVar13 = 0xa8;
      *(undefined8 *)(puVar13 + 9) = 0;
      *(undefined8 *)(puVar13 + 1) = 0;
      *(undefined8 *)(puVar13 + 0x10) = 0;
    }
    else {
      growOp3(plVar21,0xa8,0,0,0);
    }
  }
  puVar1 = (undefined8 *)(lVar25 + lVar24 * 0x20);
  if (*(char *)((long)param_1 + 199) == '\0') {
    lVar10 = *param_1;
    lVar25 = param_2[0xb];
    lVar14 = *(long *)(*(long *)(lVar10 + 0x20) + 0x38);
    plVar15 = *(long **)(lVar14 + 0x40);
    if (plVar15 != (long *)0x0) {
      lVar16 = param_2[0xc];
LAB_010b598c:
      lVar23 = plVar15[2];
      if ((*(long *)(lVar23 + 0x30) == lVar16) &&
         (pbVar18 = *(byte **)(lVar23 + 8), pbVar18 != (byte *)0x0)) {
        pbVar19 = (byte *)*param_2;
        do {
          bVar6 = *pbVar18;
          if (bVar6 == *pbVar19) {
            if (bVar6 == 0) goto code_r0x010b59fc;
          }
          else if (sqlite3UpperToLower[bVar6] != sqlite3UpperToLower[*pbVar19]) break;
          pbVar18 = pbVar18 + 1;
          pbVar19 = pbVar19 + 1;
        } while( true );
      }
      goto LAB_010b599c;
    }
joined_r0x010b5a10:
    for (; lVar25 != 0; lVar25 = *(long *)(lVar25 + 0x40)) {
      sqlite3DropTriggerPtr(param_1,lVar25);
    }
  }
  uVar17 = *param_2;
  if ((*(byte *)(param_2 + 6) >> 3 & 1) != 0) {
    sqlite3NestedParse(param_1,"DELETE FROM %Q.sqlite_sequence WHERE name=%Q",*puVar1,uVar17);
    uVar17 = *param_2;
  }
  sqlite3NestedParse(param_1,"DELETE FROM %Q.sqlite_master WHERE tbl_name=%Q and type!=\'trigger\'",
                     *puVar1,uVar17);
  cVar5 = *(char *)((long)param_2 + 0x3f);
  if (param_4 == 0) {
    if (cVar5 != '\x01') {
      uVar7 = *(uint *)(param_2 + 5);
      uVar22 = 0;
      while( true ) {
        uVar8 = uVar22 - 1;
        lVar25 = param_2[2];
        uVar22 = 0;
        if (uVar7 <= uVar8) {
          uVar22 = uVar7;
        }
        while (lVar25 != 0) {
          uVar3 = *(uint *)(lVar25 + 0x58);
          lVar25 = *(long *)(lVar25 + 0x28);
          uVar2 = uVar3;
          if (uVar3 <= uVar22) {
            uVar2 = uVar22;
          }
          if (uVar3 <= uVar8) {
            uVar22 = uVar2;
          }
        }
        if (uVar22 == 0) break;
        if (param_2[0xc] == 0) {
          iVar9 = -0x8000;
        }
        else {
          iVar9 = -1;
          plVar15 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
          do {
            lVar25 = *plVar15;
            iVar9 = iVar9 + 1;
            plVar15 = plVar15 + 4;
          } while (lVar25 != param_2[0xc]);
        }
        destroyRootPage(param_1,uVar22,iVar9);
      }
      cVar5 = *(char *)((long)param_2 + 0x3f);
      goto joined_r0x010b5b00;
    }
  }
  else {
joined_r0x010b5b00:
    if (cVar5 != '\x01') goto LAB_010b5b98;
  }
  iVar9 = (int)plVar21[0x13];
  uVar17 = *param_2;
  if (iVar9 < *(int *)((long)plVar21 + 0x9c)) {
    puVar11 = (undefined4 *)(plVar21[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar9 + 1;
    *puVar11 = 0xaa;
    puVar11[1] = param_3;
    *(undefined8 *)(puVar11 + 2) = 0;
    *(undefined8 *)(puVar11 + 4) = 0;
  }
  else {
    iVar9 = growOp3(plVar21,0xaa,param_3,0,0);
  }
  if (*(char *)(*plVar21 + 99) == '\0') {
    if (iVar9 < 0) {
      iVar9 = (int)plVar21[0x13] + -1;
    }
    vdbeChangeP4Full(plVar21,plVar21[0x12] + (long)iVar9 * 0x18,uVar17,0);
  }
  plVar15 = param_1;
  if ((long *)param_1[0x14] != (long *)0x0) {
    plVar15 = (long *)param_1[0x14];
  }
  *(undefined1 *)((long)plVar15 + 0x21) = 1;
LAB_010b5b98:
  iVar9 = (int)plVar21[0x13];
  uVar17 = *param_2;
  if (iVar9 < *(int *)((long)plVar21 + 0x9c)) {
    puVar11 = (undefined4 *)(plVar21[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar9 + 1;
    *puVar11 = 0x95;
    puVar11[1] = param_3;
    *(undefined8 *)(puVar11 + 2) = 0;
    *(undefined8 *)(puVar11 + 4) = 0;
  }
  else {
    iVar9 = growOp3(plVar21,0x95,param_3,0,0);
  }
  if (*(char *)(*plVar21 + 99) == '\0') {
    if (iVar9 < 0) {
      iVar9 = (int)plVar21[0x13] + -1;
    }
    vdbeChangeP4Full(plVar21,plVar21[0x12] + (long)iVar9 * 0x18,uVar17,0);
  }
  lVar25 = param_1[2];
  iVar9 = *(int *)(lVar25 + 0x98);
  iVar4 = **(int **)(*(long *)(*param_1 + 0x20) + lVar24 * 0x20 + 0x18);
  if (iVar9 < *(int *)(lVar25 + 0x9c)) {
    puVar11 = (undefined4 *)(*(long *)(lVar25 + 0x90) + (long)iVar9 * 0x18);
    *(int *)(lVar25 + 0x98) = iVar9 + 1;
    *puVar11 = 0x62;
    puVar11[1] = param_3;
    puVar11[2] = 1;
    puVar11[3] = iVar4 + 1;
    *(undefined8 *)(puVar11 + 4) = 0;
  }
  else {
    growOp3(lVar25,0x62,param_3,1);
  }
  lVar25 = *(long *)(*(long *)(lVar20 + 0x20) + lVar24 * 0x20 + 0x18);
  uVar12 = *(ushort *)(lVar25 + 0x72);
  if ((uVar12 >> 1 & 1) != 0) {
    plVar21 = *(long **)(lVar25 + 0x10);
    if (plVar21 != (long *)0x0) {
      do {
        if (*(char *)(plVar21[2] + 0x3f) == '\x02') {
          sqlite3DeleteColumnNames(lVar20);
        }
        plVar21 = (long *)*plVar21;
      } while (plVar21 != (long *)0x0);
      lVar25 = *(long *)(*(long *)(lVar20 + 0x20) + lVar24 * 0x20 + 0x18);
      uVar12 = *(ushort *)(lVar25 + 0x72);
    }
    *(ushort *)(lVar25 + 0x72) = uVar12 & 0xfffd;
  }
  return;
code_r0x010b59fc:
  if (lVar16 == lVar14) {
LAB_010b599c:
    if ((*(char *)(lVar23 + 0x10) != -0x6b) || (*(long *)(lVar10 + 0x230) != 0)) goto LAB_010b5980;
    uVar17 = *param_2;
    *(long *)(lVar23 + 0x30) = lVar16;
    *(undefined8 *)(lVar23 + 8) = uVar17;
  }
  *(long *)(lVar23 + 0x40) = lVar25;
  lVar25 = lVar23;
LAB_010b5980:
  plVar15 = (long *)*plVar15;
  if (plVar15 == (long *)0x0) goto joined_r0x010b5a10;
  goto LAB_010b598c;
}

