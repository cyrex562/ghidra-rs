
int windowCodeOp(long *param_1,int param_2,ulong param_3,int param_4)

{
  char cVar1;
  undefined4 uVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  char cVar7;
  int iVar8;
  long lVar9;
  byte bVar10;
  int iVar11;
  undefined8 uVar12;
  int iVar13;
  undefined4 uVar14;
  int iVar15;
  int local_54;
  int local_50;
  undefined4 local_40;
  undefined4 local_3c;
  
  iVar8 = (int)param_3;
  lVar3 = *param_1;
  lVar4 = param_1[1];
  lVar5 = param_1[2];
  iVar11 = *(int *)(lVar3 + 0x44);
  cVar1 = *(char *)(lVar4 + 0x20);
  iVar13 = iVar11 + -1;
  *(int *)(lVar3 + 0x44) = iVar13;
  if (param_2 == 2) {
    cVar7 = *(char *)(lVar4 + 0x21);
    if (cVar7 == 'Z') {
      return 0;
    }
    if (iVar8 < 1) {
      local_40 = *(undefined4 *)(lVar5 + 0x98);
      if (((*(char *)(lVar4 + 0x22) != cVar7) || (iVar8 == 0)) || (cVar1 != 'Y')) {
LAB_0048093e:
        local_50 = 0;
        goto LAB_00480946;
      }
LAB_00480730:
      cVar7 = *(char *)(lVar3 + 0x1f);
      local_50 = 0;
      if (cVar7 == '\0') {
        iVar8 = *(int *)(lVar3 + 0x38) + 1;
        iVar15 = iVar8;
LAB_00480750:
        iVar8 = iVar8 + 1;
        *(int *)(lVar3 + 0x38) = iVar8;
      }
      else {
LAB_00480ac3:
        bVar10 = cVar7 - 1;
        *(byte *)(lVar3 + 0x1f) = bVar10;
        iVar15 = *(int *)(lVar3 + 200 + (ulong)bVar10 * 4);
        if (bVar10 == 0) {
          iVar8 = *(int *)(lVar3 + 0x38);
          goto LAB_00480750;
        }
        *(byte *)(lVar3 + 0x1f) = cVar7 - 2U;
        iVar8 = *(int *)(lVar3 + 200 + (ulong)(byte)(cVar7 - 2U) * 4);
      }
      if (param_2 != 2) {
LAB_00480af9:
        if ((int)param_1[5] != 0) {
          sqlite3VdbeAddOp3(lVar5,0x85,*(undefined4 *)((long)param_1 + 0x3c),iVar15,0);
          sqlite3VdbeAddOp3(lVar5,0x39,(int)param_1[5],iVar13,iVar15);
        }
        if (iVar15 == 0) {
          if ((iVar8 != 0) && (bVar10 = *(byte *)(lVar3 + 0x1f), bVar10 < 8)) {
LAB_00480b25:
            *(byte *)(lVar3 + 0x1f) = bVar10 + 1;
            *(int *)(lVar3 + 200 + (ulong)bVar10 * 4) = iVar8;
LAB_00480b34:
            if (param_2 == 1) goto LAB_004807b0;
            if (param_2 != 2) goto LAB_00480610;
            goto LAB_00480946;
          }
        }
        else {
          bVar10 = *(byte *)(lVar3 + 0x1f);
          if (bVar10 < 8) {
            *(byte *)(lVar3 + 0x1f) = bVar10 + 1;
            *(int *)(lVar3 + 200 + (ulong)bVar10 * 4) = iVar15;
            if (iVar8 != 0) {
LAB_00480cad:
              bVar10 = *(byte *)(lVar3 + 0x1f);
              if (bVar10 < 8) goto LAB_00480b25;
              goto LAB_00480b34;
            }
          }
        }
        if (param_2 == 1) goto LAB_004807b0;
        goto LAB_00480610;
      }
LAB_00480d0c:
      sqlite3VdbeAddOp3(lVar5,0x85,*(undefined4 *)((long)param_1 + 0x2c),iVar15,0);
      sqlite3VdbeAddOp3(lVar5,0x85,*(undefined4 *)((long)param_1 + 0x3c),iVar8,0);
      sqlite3VdbeAddOp3(lVar5,0x39,iVar8,iVar13,iVar15);
      if (iVar15 == 0) {
        if (iVar8 != 0) {
          bVar10 = *(byte *)(lVar3 + 0x1f);
          if (bVar10 < 8) {
            *(byte *)(lVar3 + 0x1f) = bVar10 + 1;
            *(int *)(lVar3 + 200 + (ulong)bVar10 * 4) = iVar8;
          }
        }
      }
      else {
        bVar10 = *(byte *)(lVar3 + 0x1f);
        if (bVar10 < 8) {
          *(byte *)(lVar3 + 0x1f) = bVar10 + 1;
          *(int *)(lVar3 + 200 + (ulong)bVar10 * 4) = iVar15;
          if (iVar8 != 0) goto LAB_00480cad;
        }
      }
    }
    else if (cVar1 == 'Y') {
      local_50 = *(int *)(lVar5 + 0x98);
      uVar14 = *(undefined4 *)((long)param_1 + 0x2c);
      if (cVar7 == 'V') {
        uVar12 = 0x37;
        uVar2 = *(undefined4 *)((long)param_1 + 0x34);
      }
      else {
        uVar12 = 0x39;
        uVar2 = uVar14;
        uVar14 = *(undefined4 *)((long)param_1 + 0x34);
      }
      windowCodeRangeTest(param_1,uVar12,uVar2,param_3 & 0xffffffff,uVar14,iVar13);
      local_40 = *(undefined4 *)(lVar5 + 0x98);
      if ((*(char *)(lVar4 + 0x21) == *(char *)(lVar4 + 0x22)) && (*(char *)(lVar4 + 0x20) == 'Y'))
      {
        cVar7 = *(char *)(lVar3 + 0x1f);
        if (cVar7 != '\0') goto LAB_00480ac3;
        iVar8 = *(int *)(lVar3 + 0x38) + 2;
        iVar15 = *(int *)(lVar3 + 0x38) + 1;
        *(int *)(lVar3 + 0x38) = iVar8;
        goto LAB_00480d0c;
      }
    }
    else {
      sqlite3VdbeAddOp3(lVar5,0x31,param_3,iVar13,1);
      local_40 = *(undefined4 *)(lVar5 + 0x98);
      if (*(char *)(lVar4 + 0x21) != *(char *)(lVar4 + 0x22)) goto LAB_0048093e;
      local_50 = 0;
      if (*(char *)(lVar4 + 0x20) == 'Y') goto LAB_00480730;
    }
LAB_00480946:
    local_3c = (undefined4)param_1[6];
    iVar8 = *(int *)(lVar4 + 0x84);
    uVar14 = *(undefined4 *)((long)param_1 + 0x2c);
    if (iVar8 == 0) {
      windowAggStep_isra_0(*param_1,lVar4,uVar14,1,(int)param_1[4]);
      goto LAB_004807c3;
    }
LAB_00480631:
    sqlite3VdbeAddOp3(lVar5,0x54,iVar8,1,0);
    if (*(int *)((long)param_1 + 0x24) == param_2) goto LAB_00480650;
LAB_004807cd:
    iVar8 = *(int *)(lVar5 + 0x98);
LAB_004807d5:
    if (param_4 == 0) goto LAB_004806a0;
LAB_004807e1:
    sqlite3VdbeAddOp3(lVar5,5,uVar14,iVar8 + 2,0);
    local_54 = *(int *)(lVar5 + 0x98);
    if (local_54 < *(int *)(lVar5 + 0x9c)) {
      *(int *)(lVar5 + 0x98) = local_54 + 1;
      lVar9 = (long)local_54;
      lVar6 = *(long *)(lVar5 + 0x90);
      *(undefined8 *)(lVar6 + lVar9 * 0x18) = 0xb;
      *(undefined8 *)(lVar6 + 8 + lVar9 * 0x18) = 0;
      *(undefined8 *)(lVar6 + 0x10 + lVar9 * 0x18) = 0;
    }
    else {
      local_54 = growOp3(lVar5,0xb,0,0,0);
    }
    if (cVar1 == 'L') goto LAB_004808a0;
  }
  else {
    if (iVar8 < 1) {
      if (param_2 != 1) {
        local_40 = *(undefined4 *)(lVar5 + 0x98);
        if ((*(char *)(lVar4 + 0x21) == *(char *)(lVar4 + 0x22)) && (cVar7 = cVar1, iVar8 != 0)) {
joined_r0x0048071c:
          if (cVar7 == 'Y') goto LAB_00480730;
        }
        goto LAB_004809ea;
      }
LAB_00480760:
      local_50 = 0;
LAB_00480768:
      if (*(int *)(lVar4 + 0x84) == 0) {
        windowAggFinal_isra_0(*param_1,param_1[1],0);
      }
      local_40 = *(undefined4 *)(lVar5 + 0x98);
      if (((*(char *)(lVar4 + 0x22) == *(char *)(lVar4 + 0x21)) && (iVar8 != 0)) &&
         (*(char *)(lVar4 + 0x20) == 'Y')) {
LAB_00480c0a:
        cVar7 = *(char *)(lVar3 + 0x1f);
        if (cVar7 != '\0') goto LAB_00480ac3;
        iVar8 = *(int *)(lVar3 + 0x38) + 2;
        iVar15 = *(int *)(lVar3 + 0x38) + 1;
        *(int *)(lVar3 + 0x38) = iVar8;
        goto LAB_00480af9;
      }
LAB_004807b0:
      local_3c = (undefined4)param_1[7];
      uVar14 = *(undefined4 *)((long)param_1 + 0x34);
      windowReturnOneRow(param_1);
    }
    else {
      if (cVar1 == 'Y') {
        local_50 = *(int *)(lVar5 + 0x98);
        windowCodeRangeTest(param_1,0x36,*(undefined4 *)((long)param_1 + 0x3c),param_3 & 0xffffffff,
                            *(undefined4 *)((long)param_1 + 0x34));
        if (param_2 == 1) goto LAB_00480768;
        local_40 = *(undefined4 *)(lVar5 + 0x98);
        if ((*(char *)(lVar4 + 0x21) == *(char *)(lVar4 + 0x22)) && (*(char *)(lVar4 + 0x20) == 'Y')
           ) goto LAB_00480c0a;
      }
      else {
        sqlite3VdbeAddOp3(lVar5,0x31,param_3,iVar13,1);
        if (param_2 == 1) goto LAB_00480760;
        local_40 = *(undefined4 *)(lVar5 + 0x98);
        if (*(char *)(lVar4 + 0x22) == *(char *)(lVar4 + 0x21)) {
          cVar7 = *(char *)(lVar4 + 0x20);
          goto joined_r0x0048071c;
        }
LAB_004809ea:
        local_50 = 0;
      }
LAB_00480610:
      local_3c = (undefined4)param_1[8];
      uVar14 = *(undefined4 *)((long)param_1 + 0x3c);
      if (*(int *)(lVar4 + 0x84) != 0) {
        iVar8 = *(int *)(lVar4 + 0x88);
        goto LAB_00480631;
      }
      windowAggStep_isra_0(*param_1,lVar4,uVar14,0,(int)param_1[4]);
    }
LAB_004807c3:
    if (*(int *)((long)param_1 + 0x24) != param_2) goto LAB_004807cd;
LAB_00480650:
    sqlite3VdbeAddOp3(lVar5,0x80,uVar14,0,0);
    iVar8 = *(int *)(lVar5 + 0x98);
    if (iVar8 < 1) goto LAB_004807d5;
    *(undefined2 *)(*(long *)(lVar5 + 0x90) + ((long)iVar8 * 3 + -3) * 8 + 2) = 2;
    if (param_4 != 0) goto LAB_004807e1;
LAB_004806a0:
    sqlite3VdbeAddOp3(lVar5,5,uVar14,iVar8 + 1 + (uint)(cVar1 != 'L'),0);
    local_54 = param_4;
    if (cVar1 == 'L') goto LAB_004808a0;
    sqlite3VdbeAddOp3(lVar5,0xb,0,iVar13,0);
  }
  if ((*(int **)(lVar4 + 0x18) == (int *)0x0) || (iVar13 = **(int **)(lVar4 + 0x18), iVar13 == 0)) {
    iVar13 = 0;
    windowReadPeerValues_isra_0(*param_1,param_1[1],uVar14,0);
    windowIfNewPeer(lVar3,*(undefined8 *)(lVar4 + 0x18),0,local_3c,local_40);
    iVar8 = 0;
  }
  else {
    iVar8 = sqlite3GetTempRange(lVar3,iVar13);
    windowReadPeerValues_isra_0(*param_1,param_1[1],uVar14,iVar8);
    windowIfNewPeer(lVar3,*(undefined8 *)(lVar4 + 0x18),iVar8,local_3c,local_40);
    if (iVar13 == 1) {
      if (iVar8 != 0) {
        bVar10 = *(byte *)(lVar3 + 0x1f);
        if (bVar10 < 8) {
          *(byte *)(lVar3 + 0x1f) = bVar10 + 1;
          *(int *)(lVar3 + 200 + (ulong)bVar10 * 4) = iVar8;
        }
      }
      goto LAB_004808a0;
    }
  }
  if (*(int *)(lVar3 + 0x28) < iVar13) {
    *(int *)(lVar3 + 0x28) = iVar13;
    *(int *)(lVar3 + 0x2c) = iVar8;
  }
LAB_004808a0:
  if (local_50 != 0) {
    sqlite3VdbeAddOp3(lVar5,0xb,0,local_50,0);
  }
  lVar3 = *(long *)(lVar5 + 0x18);
  iVar11 = -iVar11;
  if (*(int *)(lVar3 + 0x44) + *(int *)(lVar3 + 0x48) < 0) {
    resizeResolveLabel(lVar3,lVar5,iVar11);
  }
  else {
    *(undefined4 *)(*(long *)(lVar3 + 0x50) + (long)iVar11 * 4) = *(undefined4 *)(lVar5 + 0x98);
  }
  return local_54;
}

