
int sqlite3_bind_parameter_count(long param_1)

{
  int iVar1;
  
  iVar1 = 0;
  if (param_1 != 0) {
    iVar1 = (int)*(short *)(param_1 + 0x20);
  }
  return iVar1;
}

