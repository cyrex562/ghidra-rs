
void sqlite3DbMallocRaw(long param_1,undefined8 param_2)

{
  if (param_1 == 0) {
    sqlite3Malloc(param_2);
    return;
  }
  sqlite3DbMallocRawNN();
  return;
}

