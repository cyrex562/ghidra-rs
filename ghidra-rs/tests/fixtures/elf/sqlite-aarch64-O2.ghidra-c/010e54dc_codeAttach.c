
void codeAttach(long *param_1,ulong param_2,char *param_3,char *param_4,char *param_5,char *param_6,
               char *param_7)

{
  uint uVar1;
  int iVar2;
  long lVar3;
  undefined8 uVar4;
  ulong uVar5;
  long lVar6;
  long *local_c8;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 local_a0;
  undefined8 uStack_98;
  long *local_90;
  code *pcStack_88;
  code *local_80;
  undefined8 uStack_78;
  long **local_68;
  
  lVar6 = *param_1;
  if ((int)param_1[6] != 0) goto LAB_010e5514;
  uStack_a8 = 0;
  local_b0 = 0;
  uStack_98 = 0;
  local_a0 = 0;
  uStack_b8 = 0;
  local_c0 = 0;
  local_c8 = param_1;
  if (param_5 == (char *)0x0) {
    uVar5 = 0;
    if (param_6 == (char *)0x0) {
LAB_010e55b8:
      if (param_7 != (char *)0x0) {
        if (*param_7 == ';') {
          *param_7 = 't';
        }
        else {
          param_2 = param_2 & 0xffffffff;
          iVar2 = sqlite3ResolveExprNames(&local_c8,param_7);
          if (iVar2 != 0) goto LAB_010e5514;
        }
      }
      uVar5 = param_2;
      if (param_4 != (char *)0x0) {
        if (*param_4 == 't') {
          uVar4 = *(undefined8 *)(param_4 + 8);
        }
        else {
          uVar4 = 0;
        }
        uVar5 = param_2 & 0xffffffff;
        iVar2 = sqlite3AuthCheck(param_1,param_2,uVar4,0,0);
        if (iVar2 != 0) goto LAB_010e5514;
      }
      lVar3 = sqlite3GetVdbe(param_1);
      if ((int)param_1[5] < 4) {
        iVar2 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = (int)param_1[7] + 4;
      }
      else {
        iVar2 = *(int *)((long)param_1 + 0x2c);
        *(int *)(param_1 + 5) = (int)param_1[5] + -4;
        *(int *)((long)param_1 + 0x2c) = iVar2 + 4;
      }
      sqlite3ExprCode(param_1,param_5,iVar2);
      sqlite3ExprCode(param_1,param_6,iVar2 + 1);
      sqlite3ExprCode(param_1,param_7,iVar2 + 2);
      if (lVar3 != 0) {
        sqlite3VdbeAddFunctionCall
                  (param_1,0,(iVar2 + 3) - (int)*param_3,iVar2 + 3,(long)*param_3,param_3,0);
        sqlite3VdbeAddOp1(lVar3,0xa4,(int)uVar5 == 0x18);
      }
    }
    else {
LAB_010e55a4:
      if (*param_6 == ';') {
        *param_6 = 't';
        goto LAB_010e55b8;
      }
      local_90 = local_c8;
      pcStack_88 = resolveExprStep;
      local_68 = &local_c8;
      local_a0 = CONCAT44(local_a0._4_4_,(uint)uVar5) & 0xfffffffff7ff6fef;
      local_80 = resolveSelectStep;
      if ((uVar5 & 0x80000) != 0) {
        local_80 = (code *)0x0;
      }
      uStack_78 = 0;
      iVar2 = *(int *)((long)local_c8 + 0x114) + *(int *)(param_6 + 0x28);
      *(int *)((long)local_c8 + 0x114) = iVar2;
      if (*(int *)(*local_c8 + 0x94) < iVar2) {
        sqlite3ErrorMsg(local_c8,"Expression tree is too large (maximum depth %d)",
                        *(int *)(*local_c8 + 0x94));
      }
      else {
        param_2 = param_2 & 0xffffffff;
        walkExpr(&local_90,param_6);
        *(int *)((long)local_90 + 0x114) =
             *(int *)((long)local_90 + 0x114) - *(int *)(param_6 + 0x28);
        uVar1 = (uint)local_a0 & 0x8010;
        local_a0 = CONCAT44(local_a0._4_4_,(uint)local_a0 | (uint)uVar5 & 0x8009010);
        *(uint *)(param_6 + 4) = *(uint *)(param_6 + 4) | uVar1;
        if ((uStack_a8._4_4_ < 1) && ((int)local_90[6] < 1)) goto LAB_010e55b8;
      }
    }
LAB_010e5514:
    if (param_5 == (char *)0x0) goto LAB_010e5524;
  }
  else {
    if (*param_5 == ';') {
      uVar5 = 0;
      *param_5 = 't';
joined_r0x010e5594:
      if (param_6 != (char *)0x0) goto LAB_010e55a4;
      goto LAB_010e55b8;
    }
    local_a0 = 0;
    iVar2 = *(int *)((long)param_1 + 0x114) + *(int *)(param_5 + 0x28);
    *(int *)((long)param_1 + 0x114) = iVar2;
    pcStack_88 = resolveExprStep;
    local_80 = resolveSelectStep;
    uStack_78 = 0;
    local_68 = &local_c8;
    local_90 = param_1;
    if (*(int *)(lVar6 + 0x94) < iVar2) {
      sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)",
                      *(int *)(lVar6 + 0x94));
    }
    else {
      param_2 = param_2 & 0xffffffff;
      walkExpr(&local_90,param_5);
      *(int *)((long)local_90 + 0x114) = *(int *)((long)local_90 + 0x114) - *(int *)(param_5 + 0x28)
      ;
      uVar5 = local_a0 & 0xffffffff;
      *(uint *)(param_5 + 4) = *(uint *)(param_5 + 4) | (uint)local_a0 & 0x8010;
      if ((uStack_a8._4_4_ < 1) && ((int)local_90[6] < 1)) goto joined_r0x010e5594;
    }
  }
  sqlite3ExprDeleteNN(lVar6,param_5);
LAB_010e5524:
  if (param_6 != (char *)0x0) {
    sqlite3ExprDeleteNN(lVar6,param_6);
  }
  if (param_7 != (char *)0x0) {
    sqlite3ExprDeleteNN(lVar6,param_7);
  }
  return;
}

