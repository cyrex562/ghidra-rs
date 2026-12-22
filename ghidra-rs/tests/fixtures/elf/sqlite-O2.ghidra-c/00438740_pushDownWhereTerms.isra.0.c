
void pushDownWhereTerms_isra_0
               (undefined8 *param_1,long param_2,char *param_3,int param_4,int param_5)

{
  char cVar1;
  ulong uVar2;
  undefined8 uVar3;
  long lVar4;
  undefined8 extraout_RDX;
  long in_FS_OFFSET;
  undefined8 *local_98;
  undefined8 local_90;
  undefined4 local_88;
  undefined8 local_80;
  undefined8 *local_78;
  code *local_70;
  code *pcStack_68;
  short local_54;
  undefined8 local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((param_3 == (char *)0x0) || ((*(uint *)(param_2 + 4) & 0x2002000) != 0)) goto LAB_004387b0;
  if (*(long *)(param_2 + 0x50) == 0) {
    if ((*(long *)(param_2 + 0x70) != 0) && (*(long *)(*(long *)(param_2 + 0x70) + 0x10) == 0))
    goto LAB_004387b0;
  }
  else {
    lVar4 = param_2;
    do {
      if (*(long *)(lVar4 + 0x70) != 0) goto LAB_004387b0;
      lVar4 = *(long *)(lVar4 + 0x50);
    } while (lVar4 != 0);
  }
  if (*(long *)(param_2 + 0x60) != 0) goto LAB_004387b0;
  cVar1 = *param_3;
  while (cVar1 == ',') {
    pushDownWhereTerms_isra_0(param_1,param_2,*(undefined8 *)(param_3 + 0x18));
    param_3 = *(char **)(param_3 + 0x10);
    cVar1 = *param_3;
  }
  if (param_5 == 0) {
    if ((*(uint *)(param_3 + 4) & 1) != 0) goto LAB_0043883b;
  }
  else {
    if ((*(uint *)(param_3 + 4) & 1) == 0) goto LAB_004387b0;
LAB_0043883b:
    if (param_4 != *(int *)(param_3 + 0x34)) goto LAB_004387b0;
  }
  local_54 = 3;
  uVar2 = (ulong)local_50 >> 0x20;
  local_50 = CONCAT44((int)uVar2,param_4);
  local_70 = exprNodeIsConstant;
  pcStack_68 = sqlite3SelectWalkFail;
  walkExpr(&local_78,param_3);
  if (local_54 != 0) {
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x1000000;
    do {
      uVar3 = exprDup(*param_1,param_3,0,0);
      unsetJoinExpr(uVar3,0xffffffff,uVar3);
      local_80 = *(undefined8 *)(param_2 + 0x20);
      local_88 = 0;
      local_98 = param_1;
      local_90 = CONCAT44(param_4,param_4);
      lVar4 = substExpr(&local_98,extraout_RDX);
      if (*(long *)(param_2 + 0x70) != 0) {
        local_50 = *(undefined8 *)(*(long *)(param_2 + 0x70) + 0x10);
        local_54 = 1;
        local_70 = exprNodeIsConstantOrGroupBy;
        pcStack_68 = (code *)0x0;
        local_78 = param_1;
        if ((lVar4 != 0) && (walkExpr(&local_78,lVar4), local_54 == 0)) {
          sqlite3ExprDeleteNN(*param_1,lVar4);
          break;
        }
      }
      if ((*(byte *)(param_2 + 4) & 8) == 0) {
        uVar3 = sqlite3ExprAnd(param_1,*(undefined8 *)(param_2 + 0x30));
        *(undefined8 *)(param_2 + 0x30) = uVar3;
      }
      else {
        uVar3 = sqlite3ExprAnd(param_1,*(undefined8 *)(param_2 + 0x40));
        *(undefined8 *)(param_2 + 0x40) = uVar3;
      }
      param_2 = *(long *)(param_2 + 0x50);
    } while (param_2 != 0);
  }
LAB_004387b0:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

