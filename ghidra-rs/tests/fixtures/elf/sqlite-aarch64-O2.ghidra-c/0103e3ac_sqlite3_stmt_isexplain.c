
ushort sqlite3_stmt_isexplain(long param_1)

{
  ushort uVar1;
  
  uVar1 = 0;
  if (param_1 != 0) {
    uVar1 = *(ushort *)(param_1 + 0xce) >> 2 & 3;
  }
  return uVar1;
}

