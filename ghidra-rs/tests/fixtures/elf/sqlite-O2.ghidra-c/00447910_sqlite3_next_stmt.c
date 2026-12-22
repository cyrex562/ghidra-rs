
undefined8 sqlite3_next_stmt(long param_1,long param_2)

{
  if (param_2 == 0) {
    return *(undefined8 *)(param_1 + 8);
  }
  return *(undefined8 *)(param_2 + 0x10);
}

