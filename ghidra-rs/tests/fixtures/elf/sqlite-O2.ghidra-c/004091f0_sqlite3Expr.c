
void sqlite3Expr(undefined8 param_1,ulong param_2,char *param_3)

{
  size_t sVar1;
  long in_FS_OFFSET;
  char *local_28;
  uint local_20;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_28 = param_3;
  if (param_3 == (char *)0x0) {
    local_20 = 0;
  }
  else {
    sVar1 = strlen(param_3);
    param_2 = param_2 & 0xffffffff;
    local_20 = (uint)sVar1 & 0x3fffffff;
  }
  sqlite3ExprAlloc(param_1,param_2,&local_28,0);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

