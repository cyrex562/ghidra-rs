
void sqlite3ExprCodeFactorable(long param_1,long param_2,ulong param_3)

{
  long in_FS_OFFSET;
  undefined1 local_48 [8];
  code *local_40;
  code *pcStack_38;
  short local_24;
  undefined4 local_20;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(char *)(param_1 + 0x23) == '\0') {
LAB_0047801d:
    if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
      sqlite3ExprCodeCopy(param_1);
      return;
    }
  }
  else {
    local_20 = 0;
    local_24 = 2;
    local_40 = exprNodeIsConstant;
    pcStack_38 = sqlite3SelectWalkFail;
    if (param_2 != 0) {
      walkExpr(local_48);
      param_3 = param_3 & 0xffffffff;
      if (local_24 == 0) goto LAB_0047801d;
    }
    if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
      sqlite3ExprCodeRunJustOnce(param_1,param_2,param_3);
      return;
    }
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

