
byte sqlite3_stmt_readonly(long param_1)

{
  byte bVar1;
  
  bVar1 = 1;
  if (param_1 != 0) {
    bVar1 = *(byte *)(param_1 + 0xce) >> 7;
  }
  return bVar1;
}

