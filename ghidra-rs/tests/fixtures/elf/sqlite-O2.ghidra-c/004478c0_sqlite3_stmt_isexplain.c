
byte sqlite3_stmt_isexplain(long param_1)

{
  byte bVar1;
  
  bVar1 = 0;
  if (param_1 != 0) {
    bVar1 = *(byte *)(param_1 + 0xce) >> 2 & 3;
  }
  return bVar1;
}

