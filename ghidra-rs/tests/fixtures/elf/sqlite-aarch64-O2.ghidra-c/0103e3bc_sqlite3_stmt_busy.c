
uint sqlite3_stmt_busy(long param_1)

{
  uint uVar1;
  
  uVar1 = 0;
  if (param_1 != 0) {
    if (*(int *)(param_1 + 0x24) != 0x2df20da3) {
      return 0;
    }
    uVar1 = ~*(uint *)(param_1 + 0x34) >> 0x1f;
  }
  return uVar1;
}

