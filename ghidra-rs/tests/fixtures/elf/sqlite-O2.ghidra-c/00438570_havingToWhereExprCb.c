
undefined8 havingToWhereExprCb(undefined8 *param_1,char *param_2)

{
  long lVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  long in_FS_OFFSET;
  char *local_68;
  code *pcStack_60;
  undefined8 uStack_58;
  undefined8 uStack_50;
  undefined8 local_48;
  undefined8 uStack_40;
  undefined8 local_38;
  undefined8 uStack_30;
  undefined8 local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  uVar3 = 0;
  if (*param_2 != ',') {
    lVar1 = param_1[5];
    local_68 = (char *)*param_1;
    uStack_40 = *(undefined8 *)(lVar1 + 0x38);
    local_48._0_6_ = CONCAT24(1,(undefined4)local_48);
    pcStack_60 = exprNodeIsConstantOrGroupBy;
    uStack_58 = 0;
    walkExpr(&local_68,param_2);
    if (((local_48._4_2_ != 0) && ((*(uint *)(param_2 + 4) & 0x20000001) != 0x20000000)) &&
       (*(long *)(param_2 + 0x38) == 0)) {
      local_68 = "1";
      pcStack_60 = (code *)CONCAT44(pcStack_60._4_4_,1);
      puVar4 = (undefined8 *)sqlite3ExprAlloc(*(undefined8 *)*param_1,0x9a,&local_68,0);
      if (puVar4 != (undefined8 *)0x0) {
        local_68 = (char *)*puVar4;
        pcStack_60 = (code *)puVar4[1];
        uVar3 = *(undefined8 *)(lVar1 + 0x30);
        uStack_58 = puVar4[2];
        uStack_50 = puVar4[3];
        local_48 = puVar4[4];
        uStack_40 = puVar4[5];
        local_38 = puVar4[6];
        uStack_30 = puVar4[7];
        uVar2 = *(undefined8 *)(param_2 + 8);
        local_28 = puVar4[8];
        *puVar4 = *(undefined8 *)param_2;
        puVar4[1] = uVar2;
        uVar2 = *(undefined8 *)(param_2 + 0x18);
        puVar4[2] = *(undefined8 *)(param_2 + 0x10);
        puVar4[3] = uVar2;
        uVar2 = *(undefined8 *)(param_2 + 0x28);
        puVar4[4] = *(undefined8 *)(param_2 + 0x20);
        puVar4[5] = uVar2;
        uVar2 = *(undefined8 *)(param_2 + 0x38);
        puVar4[6] = *(undefined8 *)(param_2 + 0x30);
        puVar4[7] = uVar2;
        puVar4[8] = *(undefined8 *)(param_2 + 0x40);
        *(char **)param_2 = local_68;
        *(code **)(param_2 + 8) = pcStack_60;
        *(undefined8 *)(param_2 + 0x40) = local_28;
        *(undefined8 *)(param_2 + 0x10) = uStack_58;
        *(undefined8 *)(param_2 + 0x18) = uStack_50;
        *(undefined8 *)(param_2 + 0x20) = local_48;
        *(undefined8 *)(param_2 + 0x28) = uStack_40;
        *(undefined8 *)(param_2 + 0x30) = local_38;
        *(undefined8 *)(param_2 + 0x38) = uStack_30;
        uVar3 = sqlite3ExprAnd(*param_1,uVar3,puVar4);
        *(undefined8 *)(lVar1 + 0x30) = uVar3;
        *(undefined2 *)((long)param_1 + 0x24) = 1;
      }
    }
    uVar3 = 1;
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}

