
undefined8 sqlite3_sql(long param_1)

{
  if (param_1 == 0) {
    return 0;
  }
  return *(undefined8 *)(param_1 + 0xf8);
}

