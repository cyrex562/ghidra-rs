
uint sqlite3CodeSubselect(undefined8 *param_1,char *param_2)

{
  char cVar1;
  undefined4 uVar2;
  long *plVar3;
  long lVar4;
  uint uVar5;
  int iVar6;
  undefined8 uVar7;
  long lVar8;
  char *pcVar9;
  long lVar10;
  undefined1 *puVar11;
  int iVar12;
  long in_FS_OFFSET;
  undefined8 local_88;
  char *local_78;
  undefined4 local_70;
  undefined1 local_68 [4];
  uint local_64;
  long local_60;
  int local_58;
  undefined8 local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(int *)(param_1 + 6) == 0) {
    plVar3 = (long *)param_1[2];
    lVar4 = *(long *)(param_2 + 0x20);
    if ((*(uint *)(param_2 + 4) & 0x2000000) != 0) {
      sqlite3VdbeExplain(param_1,0,"REUSE SUBQUERY %d",*(undefined4 *)(lVar4 + 0x10));
      sqlite3VdbeAddOp3(plVar3,0xc,*(undefined4 *)(param_2 + 0x44),*(undefined4 *)(param_2 + 0x40),0
                       );
      uVar5 = *(uint *)(param_2 + 0x2c);
      goto LAB_00474281;
    }
    iVar6 = *(int *)(param_1 + 7);
    uVar5 = *(uint *)(param_2 + 4) | 0x2000000;
    iVar12 = (int)plVar3[0x13];
    lVar10 = (long)iVar12;
    *(uint *)(param_2 + 4) = uVar5;
    iVar6 = iVar6 + 1;
    *(int *)(param_1 + 7) = iVar6;
    *(int *)(param_2 + 0x44) = iVar6;
    if (iVar12 < *(int *)((long)plVar3 + 0x9c)) {
      iVar12 = iVar12 + 1;
      lVar8 = plVar3[0x12];
      *(int *)(plVar3 + 0x13) = iVar12;
      *(int *)(lVar8 + 8 + lVar10 * 0x18) = iVar6;
      *(undefined4 *)(lVar8 + 0xc + lVar10 * 0x18) = 0;
      *(undefined8 *)(lVar8 + 0x10 + lVar10 * 0x18) = 0;
      *(undefined8 *)(lVar8 + lVar10 * 0x18) = 0x46;
    }
    else {
      iVar12 = growOp3(plVar3,0x46,0,iVar6,0);
      iVar12 = iVar12 + 1;
      uVar5 = *(uint *)(param_2 + 4);
    }
    *(int *)(param_2 + 0x40) = iVar12;
    if ((uVar5 & 0x20) == 0) {
      iVar6 = (int)plVar3[0x13];
      if (iVar6 < *(int *)((long)plVar3 + 0x9c)) {
        *(int *)(plVar3 + 0x13) = iVar6 + 1;
        lVar8 = (long)iVar6;
        lVar10 = plVar3[0x12];
        *(undefined8 *)(lVar10 + lVar8 * 0x18) = 0x11;
        *(undefined8 *)(lVar10 + 8 + lVar8 * 0x18) = 0;
        *(undefined8 *)(lVar10 + 0x10 + lVar8 * 0x18) = 0;
      }
      else {
        iVar6 = growOp3(plVar3,0x11,0,0,0);
      }
      pcVar9 = "CORRELATED ";
      uVar2 = *(undefined4 *)(lVar4 + 0x10);
      if (iVar6 != 0) {
        pcVar9 = "";
      }
    }
    else {
      uVar2 = *(undefined4 *)(lVar4 + 0x10);
      pcVar9 = "CORRELATED ";
      iVar6 = 0;
    }
    sqlite3VdbeExplain(param_1,1,"%sSCALAR SUBQUERY %d",pcVar9,uVar2);
    iVar12 = *(int *)(param_1 + 7);
    uVar5 = iVar12 + 1;
    if (*param_2 == -0x77) {
      local_58 = **(int **)(lVar4 + 0x20);
      local_68[0] = 10;
      local_50 = 0;
      *(int *)(param_1 + 7) = iVar12 + local_58;
      local_60 = (ulong)uVar5 << 0x20;
      sqlite3VdbeAddOp3(plVar3,0x49,0,uVar5,iVar12 + local_58);
      local_88 = *param_1;
      if (*(long *)(lVar4 + 0x60) != 0) goto LAB_00474127;
LAB_00474385:
      local_70 = 1;
      local_78 = "1";
      uVar7 = sqlite3ExprAlloc(local_88,0x9a,&local_78,0);
      uVar7 = sqlite3PExpr(param_1,0x93,uVar7,0);
      *(undefined8 *)(lVar4 + 0x60) = uVar7;
    }
    else {
      *(uint *)(param_1 + 7) = uVar5;
      local_50 = 0;
      local_60 = 0;
      local_58 = 0;
      local_68[0] = 3;
      sqlite3VdbeAddOp3(plVar3,0x46,0,uVar5,0);
      local_88 = *param_1;
      if (*(long *)(lVar4 + 0x60) == 0) goto LAB_00474385;
LAB_00474127:
      local_78 = "0";
      local_70 = 1;
      lVar10 = sqlite3ExprAlloc(local_88,0x9a,&local_78,0);
      uVar7 = 0;
      if (lVar10 != 0) {
        lVar8 = *(long *)(*(long *)(lVar4 + 0x60) + 0x10);
        *(undefined1 *)(lVar10 + 1) = 0x43;
        uVar7 = 0;
        if (lVar8 != 0) {
          uVar7 = exprDup(local_88,lVar8,0,0);
        }
        uVar7 = sqlite3PExpr(param_1,0x34,uVar7,lVar10);
      }
      lVar10 = *(long *)(lVar4 + 0x60);
      if (*(long *)(lVar10 + 0x10) != 0) {
        sqlite3ExprDeleteNN(local_88);
        lVar10 = *(long *)(lVar4 + 0x60);
      }
      *(undefined8 *)(lVar10 + 0x10) = uVar7;
    }
    *(undefined4 *)(lVar4 + 8) = 0;
    local_64 = uVar5;
    iVar12 = sqlite3Select(param_1,lVar4,local_68);
    uVar5 = local_64;
    if (iVar12 == 0) {
      *(uint *)(param_2 + 0x2c) = local_64;
      if (iVar6 != 0) {
        if (iVar6 < 0) {
          iVar6 = (int)plVar3[0x13] + -1;
        }
        puVar11 = &dummy_68;
        if (*(char *)(*plVar3 + 99) == '\0') {
          puVar11 = (undefined1 *)(plVar3[0x12] + (long)iVar6 * 0x18);
        }
        *(int *)(puVar11 + 8) = (int)plVar3[0x13];
      }
      sqlite3VdbeAddOp3(plVar3,0x42,*(undefined4 *)(param_2 + 0x44),0,0);
      iVar6 = (int)plVar3[0x13] + -1;
      iVar12 = *(int *)(param_2 + 0x40) + -1;
      if (*(int *)(param_2 + 0x40) + -1 < 0) {
        iVar12 = iVar6;
      }
      if (*(char *)(*plVar3 + 99) == '\0') {
        *(int *)(plVar3[0x12] + (long)iVar12 * 0x18 + 4) = iVar6;
        *(undefined1 *)((long)param_1 + 0x1f) = 0;
        *(undefined4 *)(param_1 + 5) = 0;
      }
      else {
        DAT_004db504 = iVar6;
        *(undefined1 *)((long)param_1 + 0x1f) = 0;
        *(undefined4 *)(param_1 + 5) = 0;
      }
      goto LAB_00474281;
    }
    if (*(int *)(param_1 + 6) != 0) {
      cVar1 = *param_2;
      *param_2 = -0x4b;
      param_2[2] = cVar1;
    }
  }
  uVar5 = 0;
LAB_00474281:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar5;
}

