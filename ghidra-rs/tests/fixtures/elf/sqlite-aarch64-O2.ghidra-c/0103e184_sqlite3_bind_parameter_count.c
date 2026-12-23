
long sqlite3_bind_parameter_count(long param_1)

{
  long lVar1;
  
  lVar1 = 0;
  if (param_1 != 0) {
    lVar1 = (long)*(short *)(param_1 + 0x20);
  }
  return lVar1;
}

