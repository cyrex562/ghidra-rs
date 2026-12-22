
void agginfoFree(undefined8 param_1,long param_2)

{
  if (*(long *)(param_2 + 0x20) != 0) {
    sqlite3DbFreeNN();
  }
  if (*(long *)(param_2 + 0x30) != 0) {
    sqlite3DbFreeNN();
  }
  sqlite3DbFreeNN(param_1,param_2);
  return;
}

