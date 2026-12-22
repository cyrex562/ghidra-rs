
void selectInnerLoop(long param_1,long param_2,int param_3,undefined8 *param_4,long param_5,
                    byte *param_6,undefined4 param_7,undefined4 param_8)

{
  int *piVar1;
  undefined1 uVar2;
  ushort uVar3;
  int iVar4;
  long *plVar5;
  long lVar6;
  char cVar7;
  byte bVar8;
  uint uVar9;
  undefined4 uVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  long lVar14;
  undefined1 *puVar15;
  int iVar16;
  ushort *puVar17;
  int *piVar18;
  int iVar19;
  int *piVar20;
  short sVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  long in_FS_OFFSET;
  bool bVar25;
  int local_7c;
  int local_48;
  byte local_44;
  long local_40;
  
  bVar8 = *param_6;
  plVar5 = *(long **)(param_1 + 0x10);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  uVar9 = (uint)bVar8;
  iVar4 = *(int *)(param_6 + 4);
  if (param_5 != 0) {
    cVar7 = *(char *)(param_5 + 1);
    if ((param_4 != (undefined8 *)0x0) && (piVar18 = (int *)*param_4, piVar18 != (int *)0x0)) {
      iVar19 = *(int *)(param_6 + 0xc);
      bVar25 = cVar7 == '\0';
      piVar20 = *(int **)(param_2 + 0x20);
      iVar23 = *piVar20;
      goto joined_r0x00481c3e;
    }
    if (cVar7 == '\0') goto LAB_00481bd8;
    iVar19 = *(int *)(param_6 + 0xc);
    piVar20 = *(int **)(param_2 + 0x20);
    iVar23 = *piVar20;
    if (iVar19 == 0) {
      iVar22 = 0;
      iVar16 = *(int *)(param_1 + 0x38);
      param_4 = (undefined8 *)0x0;
      bVar25 = false;
      goto LAB_00481c5e;
    }
    param_4 = (undefined8 *)0x0;
    bVar25 = false;
LAB_00481ab8:
    if (*(int *)(param_1 + 0x38) < iVar19 + iVar23) {
      *(int *)(param_1 + 0x38) = *(int *)(param_1 + 0x38) + iVar23;
    }
    iVar22 = 0;
    *(int *)(param_6 + 0x10) = iVar23;
    if (param_3 < 0) goto LAB_00481c79;
LAB_00481ae1:
    iVar16 = iVar19;
    if (0 < iVar23) {
      iVar24 = 0;
      do {
        while( true ) {
          iVar11 = (int)plVar5[0x13];
          lVar14 = (long)iVar11;
          iVar12 = iVar24 + iVar19;
          if (iVar11 < *(int *)((long)plVar5 + 0x9c)) break;
          growOp3(plVar5,0x5c,param_3,iVar24);
          iVar24 = iVar24 + 1;
          if (iVar24 == iVar23) goto joined_r0x00481ee2;
        }
        *(int *)(plVar5 + 0x13) = iVar11 + 1;
        lVar6 = plVar5[0x12];
        *(int *)(lVar6 + 8 + lVar14 * 0x18) = iVar24;
        iVar24 = iVar24 + 1;
        *(int *)(lVar6 + 4 + lVar14 * 0x18) = param_3;
        *(int *)(lVar6 + 0xc + lVar14 * 0x18) = iVar12;
        *(undefined8 *)(lVar6 + 0x10 + lVar14 * 0x18) = 0;
        *(undefined4 *)(lVar6 + lVar14 * 0x18) = 0x5c;
      } while (iVar24 != iVar23);
    }
joined_r0x00481ee2:
    if (cVar7 == '\0') goto LAB_00481bb0;
    uVar2 = *(undefined1 *)(param_5 + 1);
    uVar10 = codeDistinct(param_1,uVar2,*(undefined4 *)(param_5 + 4),param_7,
                          *(undefined8 *)(param_2 + 0x20),iVar19);
    fixDistinctOpenEph(param_1,uVar2,uVar10,*(undefined4 *)(param_5 + 8));
    if (param_4 != (undefined8 *)0x0) {
LAB_00481de0:
      switch(bVar8) {
      case 1:
        goto switchD_00481bcb_caseD_1;
      case 2:
        sqlite3VdbeAddOp3(plVar5,0x8a,iVar4,iVar19,iVar23);
        break;
      case 3:
        goto switchD_00481bcb_caseD_3;
      case 5:
      case 8:
      case 0xc:
      case 0xe:
        goto switchD_00481bcb_caseD_5;
      case 6:
      case 7:
        goto switchD_00481bcb_caseD_6;
      case 9:
      case 10:
      case 0xb:
      case 0xd:
      case 0xf:
        goto switchD_00481dfb_caseD_9;
      }
      goto switchD_00481dfb_caseD_0;
    }
    iVar24 = *(int *)(param_2 + 0xc);
    if (0 < iVar24) {
LAB_00482417:
      sqlite3VdbeAddOp3(plVar5,0x31,iVar24,param_7,1);
    }
    switch(bVar8) {
    case 1:
      goto switchD_00481bcb_caseD_1;
    case 2:
      sqlite3VdbeAddOp3(plVar5,0x8a,iVar4,iVar19,iVar23);
      break;
    case 3:
      goto switchD_00481bcb_caseD_3;
    case 5:
    case 8:
    case 0xc:
    case 0xe:
      goto switchD_00481bcb_caseD_5;
    case 6:
    case 7:
      goto switchD_00481bcb_caseD_6;
    case 9:
    case 0xd:
      goto switchD_00481f66_caseD_9;
    case 0xb:
      goto switchD_00481f66_caseD_b;
    case 0xf:
      goto switchD_00481f66_caseD_f;
    }
    goto switchD_00481f66_caseD_0;
  }
  if ((param_4 == (undefined8 *)0x0) || (piVar18 = (int *)*param_4, piVar18 == (int *)0x0)) {
LAB_00481bd8:
    if (*(int *)(param_2 + 0xc) < 1) {
      piVar20 = *(int **)(param_2 + 0x20);
      iVar19 = *(int *)(param_6 + 0xc);
      iVar23 = *piVar20;
    }
    else {
      sqlite3VdbeAddOp3(plVar5,0x31,*(int *)(param_2 + 0xc),param_7,1);
      iVar19 = *(int *)(param_6 + 0xc);
      piVar20 = *(int **)(param_2 + 0x20);
      iVar23 = *piVar20;
    }
    if (iVar19 != 0) {
      cVar7 = '\0';
      param_4 = (undefined8 *)0x0;
      bVar25 = true;
      goto LAB_00481ab8;
    }
    iVar16 = *(int *)(param_1 + 0x38);
    cVar7 = '\0';
    param_4 = (undefined8 *)0x0;
    bVar25 = true;
    iVar22 = 0;
  }
  else {
    iVar19 = *(int *)(param_6 + 0xc);
    bVar25 = true;
    piVar20 = *(int **)(param_2 + 0x20);
    cVar7 = '\0';
    iVar23 = *piVar20;
joined_r0x00481c3e:
    if (iVar19 != 0) goto LAB_00481ab8;
    iVar22 = *piVar18 + (uint)((*(byte *)((long)param_4 + 0x24) & 1) == 0);
    iVar16 = *(int *)(param_1 + 0x38) + iVar22;
  }
LAB_00481c5e:
  iVar19 = iVar16 + 1;
  *(int *)(param_6 + 0xc) = iVar19;
  *(int *)(param_1 + 0x38) = iVar16 + iVar23;
  *(int *)(param_6 + 0x10) = iVar23;
  if (-1 < param_3) goto LAB_00481ae1;
LAB_00481c79:
  iVar16 = iVar19;
  if (uVar9 == 3) {
    if (cVar7 != '\0') {
      uVar2 = *(undefined1 *)(param_5 + 1);
      uVar10 = codeDistinct(param_1,uVar2,*(undefined4 *)(param_5 + 4),param_7,piVar20,iVar19);
      fixDistinctOpenEph(param_1,uVar2,uVar10,*(undefined4 *)(param_5 + 8));
      if ((param_4 == (undefined8 *)0x0) && (iVar24 = *(int *)(param_2 + 0xc), 0 < iVar24))
      goto LAB_00482417;
    }
    goto switchD_00481bcb_caseD_3;
  }
  local_44 = uVar9 - 9 < 2 || uVar9 == 0xd;
  local_48 = iVar19;
  if ((param_4 == (undefined8 *)0x0) || ((!bVar25 || ((bVar8 & 0xfd) == 0xc)))) {
LAB_00481eb4:
    sqlite3ExprCodeExprList_isra_0(param_1,piVar20,iVar19,0,local_44);
    goto joined_r0x00481ee2;
  }
  piVar18 = (int *)*param_4;
  iVar24 = *(int *)(param_4 + 1);
  local_44 = local_44 | 0xc;
  iVar12 = *piVar18;
  if (iVar24 < iVar12) {
    puVar17 = (ushort *)(piVar18 + (long)iVar24 * 6 + 7);
    sVar21 = 1;
    do {
      if (*puVar17 != 0) {
        *(short *)(piVar20 + (long)(int)(*puVar17 - 1) * 6 + 7) = sVar21;
      }
      puVar17 = puVar17 + 0xc;
      sVar21 = sVar21 + 1;
    } while (puVar17 !=
             (ushort *)(piVar18 + ((ulong)(uint)(iVar12 - iVar24) + (long)iVar24) * 6 + 7));
  }
  if (0 < iVar23) {
    piVar18 = piVar20 + 7;
    piVar1 = piVar18 + (long)iVar23 * 6;
    do {
      if ((short)*piVar18 != 0) {
        iVar23 = iVar23 + -1;
        iVar16 = 0;
      }
      piVar18 = piVar18 + 6;
    } while (piVar1 != piVar18);
  }
  if ((*(int *)(param_2 + 8) == 0) || (iVar22 < 1)) goto LAB_00481eb4;
  iVar16 = 0;
  param_4[5] = &local_48;
  if (cVar7 != '\0') {
    uVar2 = *(undefined1 *)(param_5 + 1);
    uVar10 = codeDistinct(param_1,uVar2,*(undefined4 *)(param_5 + 4),param_7,piVar20,iVar19);
    iVar16 = 0;
    fixDistinctOpenEph(param_1,uVar2,uVar10,*(undefined4 *)(param_5 + 8));
    goto LAB_00481de0;
  }
LAB_00481bb0:
  switch(bVar8) {
  case 1:
switchD_00481bcb_caseD_1:
    if (*(char *)(param_1 + 0x1f) == '\0') {
      iVar16 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = iVar16;
    }
    else {
      bVar8 = *(char *)(param_1 + 0x1f) - 1;
      *(byte *)(param_1 + 0x1f) = bVar8;
      iVar16 = *(int *)(param_1 + 200 + (ulong)bVar8 * 4);
    }
    sqlite3VdbeAddOp3(plVar5,0x5f,iVar19,iVar23,iVar16);
    sqlite3VdbeAddOp4Int(plVar5,0x88,iVar4,iVar16,iVar19,iVar23);
    if (iVar16 != 0) {
      bVar8 = *(byte *)(param_1 + 0x1f);
      if (bVar8 < 8) {
        *(byte *)(param_1 + 0x1f) = bVar8 + 1;
        *(int *)(param_1 + 200 + (ulong)bVar8 * 4) = iVar16;
      }
    }
    break;
  case 2:
    sqlite3VdbeAddOp3(plVar5,0x8a,iVar4,iVar19,iVar23);
    break;
  case 3:
switchD_00481bcb_caseD_3:
    sqlite3VdbeAddOp3(plVar5,0x46,1,iVar4,0);
    break;
  case 5:
  case 8:
  case 0xc:
  case 0xe:
switchD_00481bcb_caseD_5:
    iVar11 = iVar22 + 1;
    iVar24 = iVar22;
    iVar12 = sqlite3GetTempRange(param_1,iVar11);
    sqlite3VdbeAddOp3(plVar5,0x5f,iVar19,iVar23,iVar12 + iVar24);
    if (uVar9 == 5) {
      sqlite3VdbeAddOp4Int(plVar5,0x1f,iVar4 + 1,(int)plVar5[0x13] + 4,iVar12,0);
      sqlite3VdbeAddOp4Int(plVar5,0x88,iVar4 + 1,iVar12,iVar19,iVar23);
    }
    if (param_4 == (undefined8 *)0x0) {
      if (*(char *)(param_1 + 0x1f) == '\0') {
        iVar19 = *(int *)(param_1 + 0x38) + 1;
        *(int *)(param_1 + 0x38) = iVar19;
      }
      else {
        bVar8 = *(char *)(param_1 + 0x1f) - 1;
        *(byte *)(param_1 + 0x1f) = bVar8;
        iVar19 = *(int *)(param_1 + 200 + (ulong)bVar8 * 4);
      }
      sqlite3VdbeAddOp3(plVar5,0x7d,iVar4,iVar19,0);
      sqlite3VdbeAddOp3(plVar5,0x7e,iVar4,iVar12,iVar19);
      if (0 < (int)plVar5[0x13]) {
        *(undefined2 *)(plVar5[0x12] + ((long)(int)plVar5[0x13] * 3 + -3) * 8 + 2) = 8;
      }
      if (iVar19 != 0) {
        bVar8 = *(byte *)(param_1 + 0x1f);
        if (bVar8 < 8) {
          *(byte *)(param_1 + 0x1f) = bVar8 + 1;
          *(int *)(param_1 + 200 + (ulong)bVar8 * 4) = iVar19;
        }
      }
      if (iVar11 != 1) {
        if (*(int *)(param_1 + 0x28) < iVar11) {
          *(int *)(param_1 + 0x28) = iVar11;
          *(int *)(param_1 + 0x2c) = iVar12;
        }
        goto switchD_00481f66_caseD_0;
      }
    }
    else {
      pushOntoSorter(param_1,param_4,param_2,iVar12 + iVar24,iVar16,1,iVar22);
      if (iVar11 != 1) {
        if (*(int *)(param_1 + 0x28) < iVar11) {
          *(int *)(param_1 + 0x28) = iVar11;
          *(int *)(param_1 + 0x2c) = iVar12;
          goto switchD_00481dfb_caseD_0;
        }
        break;
      }
    }
LAB_00482494:
    if (iVar12 != 0) {
      bVar8 = *(byte *)(param_1 + 0x1f);
      if (bVar8 < 8) {
        *(byte *)(param_1 + 0x1f) = bVar8 + 1;
        *(int *)(param_1 + 200 + (ulong)bVar8 * 4) = iVar12;
      }
    }
    break;
  case 6:
  case 7:
switchD_00481bcb_caseD_6:
    piVar18 = *(int **)(param_6 + 0x20);
    iVar16 = *piVar18;
    if (*(char *)(param_1 + 0x1f) == '\0') {
      iVar22 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = iVar22;
    }
    else {
      bVar8 = *(char *)(param_1 + 0x1f) - 1;
      *(byte *)(param_1 + 0x1f) = bVar8;
      iVar22 = *(int *)(param_1 + 200 + (ulong)bVar8 * 4);
    }
    iVar13 = iVar16 + 2;
    iVar11 = iVar16;
    iVar12 = sqlite3GetTempRange(param_1,iVar13);
    iVar11 = iVar12 + iVar11;
    iVar24 = iVar11 + 1;
    if (uVar9 == 6) {
      local_7c = sqlite3VdbeAddOp4Int(plVar5,0x1f,iVar4 + 1,0,iVar19,iVar23);
      sqlite3VdbeAddOp3(plVar5,0x5f,iVar19,iVar23,iVar24);
      sqlite3VdbeAddOp3(plVar5,0x88,iVar4 + 1,iVar24,0);
      if (0 < (int)plVar5[0x13]) {
        *(undefined2 *)(plVar5[0x12] + ((long)(int)plVar5[0x13] * 3 + -3) * 8 + 2) = 0x10;
      }
      if (0 < iVar16) goto LAB_00482108;
LAB_00482163:
      sqlite3VdbeAddOp3(plVar5,0x7c,iVar4,iVar11,0);
      sqlite3VdbeAddOp3(plVar5,0x5f,iVar12,iVar13,iVar22);
      sqlite3VdbeAddOp4Int(plVar5,0x88,iVar4,iVar22,iVar12,iVar13);
      if (local_7c != 0) {
        if (local_7c < 0) {
          local_7c = (int)plVar5[0x13] + -1;
        }
        puVar15 = &dummy_68;
        if (*(char *)(*plVar5 + 99) == '\0') {
          puVar15 = (undefined1 *)(plVar5[0x12] + (long)local_7c * 0x18);
        }
        *(int *)(puVar15 + 8) = (int)plVar5[0x13];
      }
    }
    else {
      sqlite3VdbeAddOp3(plVar5,0x5f,iVar19,iVar23,iVar24);
      local_7c = 0;
      if (0 < iVar16) {
LAB_00482108:
        puVar17 = (ushort *)(piVar18 + 7);
        iVar23 = 0;
        do {
          uVar3 = *puVar17;
          iVar24 = iVar12 + iVar23;
          iVar23 = iVar23 + 1;
          puVar17 = puVar17 + 0xc;
          sqlite3VdbeAddOp3(plVar5,0x4f,iVar19 + -1 + (uint)uVar3,iVar24,0);
        } while (iVar23 < iVar16);
        goto LAB_00482163;
      }
      sqlite3VdbeAddOp3(plVar5,0x7c,iVar4,iVar11,0);
      sqlite3VdbeAddOp3(plVar5,0x5f,iVar12,iVar13,iVar22);
      sqlite3VdbeAddOp4Int(plVar5,0x88,iVar4,iVar22,iVar12,iVar13);
    }
    if (iVar22 != 0) {
      bVar8 = *(byte *)(param_1 + 0x1f);
      if (bVar8 < 8) {
        *(byte *)(param_1 + 0x1f) = bVar8 + 1;
        *(int *)(param_1 + 200 + (ulong)bVar8 * 4) = iVar22;
      }
    }
    if (iVar13 == 1) goto LAB_00482494;
    if (*(int *)(param_1 + 0x28) < iVar13) {
      *(int *)(param_1 + 0x28) = iVar13;
      *(int *)(param_1 + 0x2c) = iVar12;
    }
    break;
  case 9:
  case 0xd:
    if (param_4 != (undefined8 *)0x0) {
switchD_00481dfb_caseD_9:
      pushOntoSorter(param_1,param_4,param_2,iVar19,iVar16,iVar23,iVar22);
      goto switchD_00481dfb_caseD_0;
    }
switchD_00481f66_caseD_9:
    if (uVar9 == 0xd) {
      sqlite3VdbeAddOp3(plVar5,0xe,*(undefined4 *)(param_6 + 4),0,0);
    }
    else {
      sqlite3VdbeAddOp3(plVar5,0x52,iVar19,iVar23,0);
    }
    goto switchD_00481f66_caseD_0;
  case 10:
    if (param_4 != (undefined8 *)0x0) goto switchD_00481dfb_caseD_9;
    goto switchD_00481f66_caseD_0;
  case 0xb:
    if (param_4 != (undefined8 *)0x0) goto switchD_00481dfb_caseD_9;
switchD_00481f66_caseD_b:
    if (*(char *)(param_1 + 0x1f) == '\0') {
      iVar16 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = iVar16;
    }
    else {
      bVar8 = *(char *)(param_1 + 0x1f) - 1;
      *(byte *)(param_1 + 0x1f) = bVar8;
      iVar16 = *(int *)(param_1 + 200 + (ulong)bVar8 * 4);
    }
    sqlite3VdbeAddOp4(plVar5,0x5f,iVar19,iVar23,iVar16,*(undefined8 *)(param_6 + 0x18),iVar23);
    sqlite3VdbeAddOp4Int(plVar5,0x88,iVar4,iVar16,iVar19,iVar23);
    if (iVar16 != 0) {
      bVar8 = *(byte *)(param_1 + 0x1f);
      if (bVar8 < 8) {
        *(byte *)(param_1 + 0x1f) = bVar8 + 1;
        *(int *)(param_1 + 200 + (ulong)bVar8 * 4) = iVar16;
      }
    }
    goto switchD_00481f66_caseD_0;
  case 0xf:
    if (param_4 != (undefined8 *)0x0) goto switchD_00481dfb_caseD_9;
switchD_00481f66_caseD_f:
    iVar16 = *(int *)(param_6 + 8);
    if (*(char *)(param_1 + 0x1f) == '\0') {
      iVar22 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = iVar22;
    }
    else {
      bVar8 = *(char *)(param_1 + 0x1f) - 1;
      *(byte *)(param_1 + 0x1f) = bVar8;
      iVar22 = *(int *)(param_1 + 200 + (ulong)bVar8 * 4);
    }
    sqlite3VdbeAddOp3(plVar5,0x32,iVar19,param_8,0);
    sqlite3VdbeAddOp3(plVar5,0x5f,iVar19 - (iVar16 >> 0x1f),iVar23 + (iVar16 >> 0x1f),iVar22);
    if (iVar16 < 0) {
      sqlite3VdbeAddOp3(plVar5,0x7e,iVar4,iVar22,iVar19);
    }
    else {
      sqlite3VdbeAddOp4Int(plVar5,0x88,iVar4,iVar22,iVar19,iVar16);
    }
    goto switchD_00481f66_caseD_0;
  }
  if (param_4 == (undefined8 *)0x0) {
switchD_00481f66_caseD_0:
    if (*(int *)(param_2 + 8) != 0) {
      sqlite3VdbeAddOp3(plVar5,0x3c,*(int *)(param_2 + 8),param_8,0);
    }
  }
switchD_00481dfb_caseD_0:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

