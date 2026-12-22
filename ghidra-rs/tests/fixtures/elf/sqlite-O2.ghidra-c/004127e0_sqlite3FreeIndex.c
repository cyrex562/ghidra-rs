
void sqlite3FreeIndex(undefined8 param_1,long param_2)

{
  if (*(long *)(param_2 + 0x48) != 0) {
    sqlite3ExprDeleteNN();
  }
  if (*(long *)(param_2 + 0x50) != 0) {
    exprListDeleteNN(param_1);
  }
  if (*(long *)(param_2 + 0x20) != 0) {
    sqlite3DbFreeNN(param_1);
  }
  if (((*(byte *)(param_2 + 99) & 0x10) != 0) && (*(long *)(param_2 + 0x40) != 0)) {
    sqlite3DbFreeNN(param_1);
  }
  sqlite3DbFreeNN(param_1,param_2);
  return;
}

