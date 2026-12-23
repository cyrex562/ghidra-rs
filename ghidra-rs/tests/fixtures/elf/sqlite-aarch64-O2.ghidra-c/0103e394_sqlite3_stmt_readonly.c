
ushort sqlite3_stmt_readonly(long param_1)

{
  if (param_1 == 0) {
    return 1;
  }
  return *(ushort *)(param_1 + 0xce) >> 7 & 1;
}

