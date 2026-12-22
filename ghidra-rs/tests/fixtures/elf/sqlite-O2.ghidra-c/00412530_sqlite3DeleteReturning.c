
void sqlite3DeleteReturning(long param_1,long param_2)

{
  sqlite3HashInsert(*(long *)(*(long *)(param_1 + 0x20) + 0x38) + 0x38,"sqlite_returning",0);
  if (*(long *)(param_2 + 8) != 0) {
    exprListDeleteNN(param_1);
  }
  sqlite3DbFreeNN(param_1,param_2);
  return;
}

