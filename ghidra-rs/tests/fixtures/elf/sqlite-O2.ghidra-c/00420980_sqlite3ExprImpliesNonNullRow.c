
undefined2 sqlite3ExprImpliesNonNullRow(char *param_1,undefined4 param_2)

{
  undefined2 uVar1;
  int iVar2;
  long in_FS_OFFSET;
  undefined1 local_58 [8];
  code *local_50;
  undefined8 uStack_48;
  undefined8 local_40;
  undefined2 local_34;
  undefined4 local_30;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  uVar1 = 0;
  if (param_1 != (char *)0x0) {
    do {
      while( true ) {
        if ((*(uint *)(param_1 + 4) & 0x41000) == 0) {
          if (*param_1 != '3') {
            if (*param_1 != ',') goto LAB_00420a49;
            goto LAB_00420a0f;
          }
          param_1 = *(char **)(param_1 + 0x10);
          local_40 = 0;
          local_34 = 0;
          local_50 = impliesNotNullRow;
          uStack_48 = 0;
          if (param_1 != (char *)0x0) goto LAB_00420a49;
          uVar1 = 0;
          local_30 = param_2;
          goto LAB_004209d1;
        }
        if ((*(uint *)(param_1 + 4) & 0x40000) != 0) break;
        param_1 = *(char **)(param_1 + 0x10);
        if (param_1 == (char *)0x0) goto LAB_004209cf;
      }
      param_1 = *(char **)(*(long *)(param_1 + 0x20) + 8);
    } while (param_1 != (char *)0x0);
LAB_004209cf:
    uVar1 = 0;
  }
  goto LAB_004209d1;
  while (param_1 = *(char **)(param_1 + 0x18), *param_1 == ',') {
LAB_00420a0f:
    iVar2 = sqlite3ExprImpliesNonNullRow(*(undefined8 *)(param_1 + 0x10),param_2);
    if (iVar2 != 0) {
      uVar1 = 1;
      goto LAB_004209d1;
    }
  }
LAB_00420a49:
  uStack_48 = 0;
  local_50 = impliesNotNullRow;
  local_34 = 0;
  local_40 = 0;
  local_30 = param_2;
  walkExpr(local_58,param_1);
  uVar1 = local_34;
LAB_004209d1:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar1;
}

