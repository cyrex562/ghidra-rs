
void generateSortTail(long param_1,long param_2,undefined8 *param_3,int param_4,byte *param_5)

{
  int iVar1;
  short *psVar2;
  char cVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  undefined4 uVar7;
  int iVar8;
  int iVar9;
  long *plVar10;
  int *piVar11;
  byte bVar12;
  int iVar13;
  int iVar14;
  long lVar15;
  short *psVar16;
  long lVar17;
  long lVar18;
  ulong uVar19;
  byte bVar20;
  uint uVar21;
  undefined1 *puVar22;
  int iVar23;
  int iVar24;
  int iVar25;
  ushort *puVar26;
  undefined8 uVar27;
  undefined8 extraout_XMM0_Qa;
  int local_70;
  int local_6c;
  int local_5c;
  
  uVar4 = *(uint *)((long)param_3 + 0x1c);
  iVar5 = *(int *)((long)param_3 + 0x14);
  plVar10 = *(long **)(param_1 + 0x10);
  piVar11 = (int *)*param_3;
  iVar6 = *(int *)(param_1 + 0x44);
  iVar13 = iVar6 + -1;
  *(int *)(param_1 + 0x44) = iVar13;
  bVar12 = *param_5;
  uVar7 = *(undefined4 *)(param_5 + 4);
  lVar17 = *(long *)(param_2 + 0x20);
  if (iVar5 != 0) {
    sqlite3VdbeAddOp3(plVar10,0xc,*(undefined4 *)(param_3 + 2),iVar5,0);
    sqlite3VdbeGoto_isra_0(plVar10,uVar4);
    lVar15 = plVar10[3];
    if (*(int *)(lVar15 + 0x44) + *(int *)(lVar15 + 0x48) < 0) {
      resizeResolveLabel(lVar15,plVar10);
    }
    else {
      *(int *)(*(long *)(lVar15 + 0x50) + (long)(int)~*(uint *)((long)param_3 + 0x14) * 4) =
           (int)plVar10[0x13];
    }
  }
  iVar5 = *(int *)((long)param_3 + 0xc);
  uVar27 = CONCAT44(uVar4,iVar5);
  if (((byte)(bVar12 - 9) < 2) || (bVar12 == 0xd)) {
    local_70 = 0;
    iVar23 = *(int *)(param_5 + 0xc);
  }
  else {
    cVar3 = *(char *)(param_1 + 0x1f);
    if (cVar3 == '\0') {
      iVar23 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = iVar23;
      local_70 = iVar23;
      if ((bVar12 & 0xfd) != 0xc) goto LAB_00423bd0;
LAB_00423c36:
      iVar23 = iVar23 + 1;
      param_4 = 0;
      *(int *)(param_1 + 0x38) = iVar23;
    }
    else {
      bVar20 = cVar3 - 1;
      *(byte *)(param_1 + 0x1f) = bVar20;
      local_70 = *(int *)(param_1 + 200 + (ulong)bVar20 * 4);
      if ((bVar12 & 0xfd) == 0xc) {
        if (bVar20 == 0) {
          iVar23 = *(int *)(param_1 + 0x38);
          goto LAB_00423c36;
        }
        param_4 = 0;
        *(byte *)(param_1 + 0x1f) = cVar3 - 2U;
        iVar23 = *(int *)(param_1 + 200 + (ulong)(byte)(cVar3 - 2U) * 4);
      }
      else {
LAB_00423bd0:
        iVar23 = sqlite3GetTempRange(param_1,param_4);
        uVar27 = extraout_XMM0_Qa;
      }
    }
  }
  iVar24 = *piVar11;
  iVar8 = *(int *)(param_3 + 1);
  local_6c = (iVar24 - iVar8) + 1;
  if ((*(byte *)((long)param_3 + 0x24) & 1) == 0) {
    local_5c = (int)plVar10[0x13];
    lVar15 = (long)local_5c;
    if (local_5c < *(int *)((long)plVar10 + 0x9c)) {
      local_5c = local_5c + 1;
      lVar18 = plVar10[0x12];
      *(int *)(plVar10 + 0x13) = local_5c;
      *(undefined4 *)(lVar18 + 0xc + lVar15 * 0x18) = 0;
      *(undefined8 *)(lVar18 + 0x10 + lVar15 * 0x18) = 0;
      *(undefined4 *)(lVar18 + lVar15 * 0x18) = 0x25;
      *(undefined8 *)(lVar18 + 4 + lVar15 * 0x18) = uVar27;
    }
    else {
      local_5c = growOp3(plVar10,0x25,iVar5,uVar4,0);
      local_5c = local_5c + 1;
    }
    iVar25 = iVar5;
    if (0 < *(int *)(param_2 + 0xc)) {
      sqlite3VdbeAddOp3(plVar10,0x31,*(int *)(param_2 + 0xc),iVar13,1);
    }
  }
  else {
    iVar25 = *(int *)(param_1 + 0x34);
    iVar1 = *(int *)(param_1 + 0x38) + 1;
    *(int *)(param_1 + 0x34) = iVar25 + 1;
    iVar14 = *(int *)((long)param_3 + 0x14);
    *(int *)(param_1 + 0x38) = iVar1;
    if (iVar14 == 0) {
      sqlite3VdbeAddOp3(plVar10,0x77,iVar25,iVar1,param_4 + local_6c);
      lVar15 = (long)(int)plVar10[0x13];
LAB_004234dc:
      if ((int)lVar15 < *(int *)((long)plVar10 + 0x9c)) goto LAB_004234e8;
LAB_004237a4:
      local_5c = growOp3(plVar10,0x24,iVar5,uVar4,0);
      local_5c = local_5c + 1;
    }
    else {
      iVar14 = (int)plVar10[0x13];
      if (iVar14 < *(int *)((long)plVar10 + 0x9c)) {
        *(int *)(plVar10 + 0x13) = iVar14 + 1;
        lVar18 = (long)iVar14;
        lVar15 = plVar10[0x12];
        *(undefined8 *)(lVar15 + lVar18 * 0x18) = 0x11;
        *(undefined8 *)(lVar15 + 8 + lVar18 * 0x18) = 0;
        *(undefined8 *)(lVar15 + 0x10 + lVar18 * 0x18) = 0;
      }
      else {
        iVar14 = growOp3(plVar10,0x11,0,0,0);
      }
      sqlite3VdbeAddOp3(plVar10,0x77,iVar25,iVar1,param_4 + local_6c);
      iVar9 = (int)plVar10[0x13];
      lVar15 = (long)iVar9;
      if (iVar14 == 0) goto LAB_004234dc;
      if (iVar14 < 0) {
        iVar14 = iVar9 + -1;
      }
      puVar22 = &dummy_68;
      if (*(char *)(*plVar10 + 99) == '\0') {
        puVar22 = (undefined1 *)(plVar10[0x12] + (long)iVar14 * 0x18);
      }
      *(int *)(puVar22 + 8) = iVar9;
      if (*(int *)((long)plVar10 + 0x9c) <= iVar9) goto LAB_004237a4;
LAB_004234e8:
      local_5c = (int)lVar15 + 1;
      lVar18 = plVar10[0x12];
      *(int *)(plVar10 + 0x13) = local_5c;
      *(undefined4 *)(lVar18 + 0xc + lVar15 * 0x18) = 0;
      *(undefined8 *)(lVar18 + 0x10 + lVar15 * 0x18) = 0;
      *(undefined4 *)(lVar18 + lVar15 * 0x18) = 0x24;
      *(undefined8 *)(lVar18 + 4 + lVar15 * 0x18) = uVar27;
    }
    if (0 < *(int *)(param_2 + 0xc)) {
      sqlite3VdbeAddOp3(plVar10,0x31,*(int *)(param_2 + 0xc),iVar13,1);
    }
    sqlite3VdbeAddOp3(plVar10,0x83,iVar5,iVar1,iVar25);
    local_6c = iVar24 - iVar8;
  }
  if (0 < param_4) {
    iVar13 = local_6c + -1;
    psVar16 = (short *)(lVar17 + 0x1c);
    psVar2 = psVar16 + (long)param_4 * 0xc;
    do {
      iVar13 = iVar13 + (uint)(*psVar16 == 0);
      psVar16 = psVar16 + 0xc;
    } while (psVar16 != psVar2);
    iVar24 = iVar23 + -1 + param_4;
    puVar26 = (ushort *)(lVar17 + 4 + (long)param_4 * 0x18);
    while( true ) {
      iVar1 = iVar13;
      iVar8 = *puVar26 - 1;
      if (*puVar26 == 0) {
        iVar1 = iVar13 + -1;
        iVar8 = iVar13;
      }
      iVar13 = iVar1;
      iVar1 = (int)plVar10[0x13];
      lVar17 = (long)iVar1;
      if (iVar1 < *(int *)((long)plVar10 + 0x9c)) {
        *(int *)(plVar10 + 0x13) = iVar1 + 1;
        lVar15 = plVar10[0x12];
        *(int *)(lVar15 + 4 + lVar17 * 0x18) = iVar25;
        *(int *)(lVar15 + 8 + lVar17 * 0x18) = iVar8;
        *(int *)(lVar15 + 0xc + lVar17 * 0x18) = iVar24;
        *(undefined8 *)(lVar15 + 0x10 + lVar17 * 0x18) = 0;
        *(undefined4 *)(lVar15 + lVar17 * 0x18) = 0x5c;
      }
      else {
        growOp3(plVar10,0x5c,iVar25,iVar8,iVar24);
      }
      if (iVar23 == iVar24) break;
      puVar26 = puVar26 + -0xc;
      iVar24 = iVar24 + -1;
    }
  }
  switch(bVar12) {
  case 10:
    break;
  case 0xb:
    sqlite3VdbeAddOp4(plVar10,0x5f,iVar23,param_4,local_70,*(undefined8 *)(param_5 + 0x18),param_4);
    sqlite3VdbeAddOp4Int(plVar10,0x88,uVar7,local_70,iVar23,param_4);
    if (local_70 == 0) goto LAB_00423860;
    uVar19 = (ulong)*(byte *)(param_1 + 0x1f);
    if (param_4 == 1) goto LAB_00423991;
    if (*(int *)(param_1 + 0x28) < param_4) {
      *(int *)(param_1 + 0x28) = param_4;
      *(int *)(param_1 + 0x2c) = iVar23;
    }
    goto LAB_00423960;
  case 0xc:
  case 0xe:
    sqlite3VdbeAddOp3(plVar10,0x5c,iVar25,local_6c,iVar23);
    sqlite3VdbeAddOp3(plVar10,0x7d,uVar7,local_70,0);
    sqlite3VdbeAddOp3(plVar10,0x7e,uVar7,iVar23,local_70);
    if (0 < (int)plVar10[0x13]) {
      *(undefined2 *)(plVar10[0x12] + ((long)(int)plVar10[0x13] * 3 + -3) * 8 + 2) = 8;
    }
    break;
  default:
    if (bVar12 == 9) {
      sqlite3VdbeAddOp3(plVar10,0x52,*(undefined4 *)(param_5 + 0xc),param_4,0);
    }
    else {
      sqlite3VdbeAddOp3(plVar10,0xe,*(undefined4 *)(param_5 + 4),0,0);
    }
    goto joined_r0x00423a2d;
  case 0xf:
    iVar13 = *(int *)(param_5 + 8);
    if (*(char *)(param_1 + 0x1f) == '\0') {
      iVar24 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = iVar24;
    }
    else {
      bVar12 = *(char *)(param_1 + 0x1f) - 1;
      *(byte *)(param_1 + 0x1f) = bVar12;
      iVar24 = *(int *)(param_1 + 200 + (ulong)bVar12 * 4);
    }
    iVar8 = iVar13 >> 0x1f;
    sqlite3VdbeAddOp3(plVar10,0x5f,iVar23 - iVar8,param_4 + iVar8,iVar24);
    if (iVar13 < 0) {
      sqlite3VdbeAddOp3(plVar10,0x7e,uVar7,iVar24,iVar23);
    }
    else {
      sqlite3VdbeAddOp4Int(plVar10,0x88);
    }
joined_r0x00423a2d:
    if (local_70 == 0) goto LAB_00423860;
    goto LAB_0042398c;
  }
  if (local_70 != 0) {
LAB_0042398c:
    uVar19 = (ulong)*(byte *)(param_1 + 0x1f);
LAB_00423991:
    if (iVar23 != 0) {
      if (7 < (byte)uVar19) goto LAB_00423860;
      uVar21 = (int)uVar19 + 1;
      *(char *)(param_1 + 0x1f) = (char)uVar21;
      *(int *)(param_1 + 200 + uVar19 * 4) = iVar23;
      uVar19 = (ulong)(uVar21 & 0xff);
    }
LAB_00423960:
    if ((byte)uVar19 < 8) {
      *(byte *)(param_1 + 0x1f) = (byte)uVar19 + 1;
      *(int *)(param_1 + 200 + uVar19 * 4) = local_70;
    }
  }
LAB_00423860:
  lVar17 = plVar10[3];
  if (*(int *)(lVar17 + 0x44) + *(int *)(lVar17 + 0x48) < 0) {
    resizeResolveLabel(lVar17,plVar10);
  }
  else {
    *(int *)(*(long *)(lVar17 + 0x50) + (long)-iVar6 * 4) = (int)plVar10[0x13];
  }
  if ((*(byte *)((long)param_3 + 0x24) & 1) == 0) {
    sqlite3VdbeAddOp3(plVar10,5,iVar5,local_5c,0);
    iVar5 = *(int *)(param_3 + 2);
  }
  else {
    sqlite3VdbeAddOp3(plVar10,3,iVar5,local_5c,0);
    iVar5 = *(int *)(param_3 + 2);
  }
  if (iVar5 != 0) {
    sqlite3VdbeAddOp3(plVar10,0x42,iVar5,0,0);
  }
  lVar17 = plVar10[3];
  if (*(int *)(lVar17 + 0x44) + *(int *)(lVar17 + 0x48) < 0) {
    resizeResolveLabel(lVar17,plVar10);
    return;
  }
  *(int *)(*(long *)(lVar17 + 0x50) + (long)(int)~uVar4 * 4) = (int)plVar10[0x13];
  return;
}

