
void fkScanChildren(long *param_1,long param_2,long param_3,long param_4,long *param_5,long param_6,
                   undefined4 param_7,int param_8)

{
  byte bVar1;
  undefined4 uVar2;
  long lVar3;
  short sVar4;
  uint uVar5;
  size_t sVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  long *plVar9;
  long lVar10;
  undefined8 uVar11;
  int iVar12;
  undefined1 *puVar13;
  undefined8 extraout_RDX;
  long lVar14;
  long in_FS_OFFSET;
  long local_b8;
  long **local_b0;
  int local_94;
  long *local_78;
  ulong local_70;
  undefined1 local_68 [16];
  undefined1 local_58 [16];
  undefined8 local_48;
  long local_40;
  
  lVar3 = *param_1;
  plVar9 = (long *)param_1[2];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (plVar9 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(lVar3 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar9 = (long *)sqlite3VdbeCreate(param_1);
    if (param_8 != -1) goto LAB_00485398;
LAB_00485567:
    local_94 = (int)plVar9[0x13];
    bVar1 = *(byte *)((long)param_5 + 0x2c);
    if (local_94 < *(int *)((long)plVar9 + 0x9c)) {
      *(int *)(plVar9 + 0x13) = local_94 + 1;
      lVar10 = (long)local_94;
      lVar14 = plVar9[0x12];
      *(uint *)(lVar14 + 4 + lVar10 * 0x18) = (uint)bVar1;
      *(undefined8 *)(lVar14 + 8 + lVar10 * 0x18) = 0;
      *(undefined8 *)(lVar14 + 0x10 + lVar10 * 0x18) = 0;
      *(undefined4 *)(lVar14 + lVar10 * 0x18) = 0x30;
    }
    else {
      local_94 = growOp3(plVar9,0x30,bVar1,0,0);
    }
    if ((int)param_5[5] < 1) {
      local_b8 = 0;
      goto LAB_004854b2;
    }
LAB_004853ae:
    lVar14 = 0;
    local_b8 = 0;
    do {
      iVar12 = -1;
      if (param_4 != 0) {
        iVar12 = (int)*(short *)(*(long *)(param_4 + 8) + lVar14 * 2);
      }
      uVar8 = exprTableRegister(param_1,param_3,param_7,iVar12);
      if (param_6 == 0) {
        sVar4 = (short)param_5[8];
      }
      else {
        sVar4 = (short)*(undefined4 *)(param_6 + lVar14 * 4);
      }
      local_78 = *(long **)((long)sVar4 * 0x10 + *(long *)(*param_5 + 8));
      if (local_78 == (long *)0x0) {
        uVar5 = 0;
      }
      else {
        sVar6 = strlen((char *)local_78);
        uVar5 = (uint)sVar6 & 0x3fffffff;
      }
      local_70 = CONCAT44(local_70._4_4_,uVar5);
      lVar14 = lVar14 + 1;
      uVar7 = sqlite3ExprAlloc(lVar3,0x3b,&local_78,0);
      uVar8 = sqlite3PExpr(param_1,0x35,uVar8,uVar7);
      local_b8 = sqlite3ExprAnd(param_1,local_b8,uVar8);
    } while ((int)lVar14 < (int)param_5[5]);
  }
  else {
    if (param_8 == -1) goto LAB_00485567;
LAB_00485398:
    local_94 = 0;
    if (0 < (int)param_5[5]) goto LAB_004853ae;
    local_b8 = 0;
  }
  local_b0 = &local_78;
  if ((*param_5 == param_3) && (param_8 == 1)) {
    if ((*(byte *)(param_3 + 0x30) & 0x80) == 0) {
      uVar8 = exprTableRegister(param_1,param_3,param_7,0xffffffff);
      local_78 = (long *)0x0;
      local_70 = local_70 & 0xffffffff00000000;
      uVar2 = *(undefined4 *)(param_2 + 0x48);
      lVar14 = sqlite3ExprAlloc(lVar3,0xa6,local_b0,0);
      if (lVar14 != 0) {
        *(long *)(lVar14 + 0x40) = param_3;
        *(undefined4 *)(lVar14 + 0x2c) = uVar2;
        *(undefined2 *)(lVar14 + 0x30) = 0xffff;
      }
      uVar8 = sqlite3PExpr(param_1,0x34,uVar8,lVar14);
    }
    else {
      lVar14 = 0;
      uVar8 = 0;
      if (*(short *)(param_4 + 0x5e) != 0) {
        uVar8 = 0;
        do {
          sVar4 = *(short *)(*(long *)(param_4 + 8) + lVar14 * 2);
          uVar7 = exprTableRegister(param_1,param_3,param_7);
          local_78 = *(long **)((long)sVar4 * 0x10 + *(long *)(param_3 + 8));
          if (local_78 == (long *)0x0) {
            uVar5 = 0;
          }
          else {
            sVar6 = strlen((char *)local_78);
            uVar5 = (uint)sVar6 & 0x3fffffff;
          }
          local_70 = CONCAT44(local_70._4_4_,uVar5);
          lVar14 = lVar14 + 1;
          uVar11 = sqlite3ExprAlloc(lVar3,0x3b,local_b0,0);
          uVar7 = sqlite3PExpr(param_1,0x2d,uVar7,uVar11);
          uVar8 = sqlite3ExprAnd(param_1,uVar8,uVar7);
        } while ((int)lVar14 < (int)(uint)*(ushort *)(param_4 + 0x5e));
      }
      uVar8 = sqlite3PExpr(param_1,0x13,uVar8,0);
    }
    local_b8 = sqlite3ExprAnd(param_1,local_b8,uVar8);
  }
LAB_004854b2:
  local_b0 = &local_78;
  local_48 = 0;
  local_68 = (undefined1  [16])0x0;
  local_58 = (undefined1  [16])0x0;
  local_78 = param_1;
  local_70 = param_2;
  sqlite3ResolveExprNames(local_b0,local_b8);
  if ((int)param_1[6] == 0) {
    lVar14 = sqlite3WhereBegin(param_1,param_2,local_b8,0,0,0);
    sqlite3VdbeAddOp3(plVar9,0x9c,*(undefined1 *)((long)param_5 + 0x2c),param_8,0);
    if (lVar14 != 0) {
      sqlite3WhereEnd(lVar14,0x4854e6,extraout_RDX,0);
    }
  }
  if (local_b8 != 0) {
    sqlite3ExprDeleteNN(lVar3,local_b8);
  }
  if (local_94 != 0) {
    iVar12 = (int)plVar9[0x13] + -1;
    if (iVar12 == local_94) {
      *(int *)(plVar9 + 0x13) = local_94;
    }
    else {
      puVar13 = &dummy_68;
      if (-1 < local_94) {
        iVar12 = local_94;
      }
      if (*(char *)(*plVar9 + 99) == '\0') {
        puVar13 = (undefined1 *)(plVar9[0x12] + (long)iVar12 * 0x18);
      }
      *(int *)(puVar13 + 8) = (int)plVar9[0x13];
    }
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

