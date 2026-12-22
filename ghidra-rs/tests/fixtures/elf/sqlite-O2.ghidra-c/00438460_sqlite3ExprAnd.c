
long sqlite3ExprAnd(undefined8 *param_1,long param_2,long param_3)

{
  undefined8 uVar1;
  long lVar2;
  undefined8 uVar3;
  long in_FS_OFFSET;
  char *local_28;
  undefined4 local_20;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 != 0) {
    if (param_3 == 0) {
      param_3 = param_2;
    }
    else {
      if ((((*(uint *)(param_2 + 4) & 0x20000001) != 0x20000000) &&
          ((*(uint *)(param_3 + 4) & 0x20000001) != 0x20000000)) ||
         (1 < *(byte *)((long)param_1 + 0x10c))) {
        if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
          lVar2 = sqlite3PExpr(param_1,0x2c,param_2);
          return lVar2;
        }
        goto LAB_00438562;
      }
      uVar1 = *param_1;
      uVar3 = sqlite3ExprListAppend(param_1,param_1[0xb],param_2);
      param_1[0xb] = uVar3;
      uVar3 = sqlite3ExprListAppend(param_1,uVar3,param_3);
      local_20 = 1;
      param_1[0xb] = uVar3;
      local_28 = "0";
      param_3 = sqlite3ExprAlloc(uVar1,0x9a,&local_28,0);
    }
  }
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return param_3;
  }
LAB_00438562:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

