
undefined2 sqlite3_data_count(long param_1)

{
  if ((param_1 == 0) || (*(long *)(param_1 + 0xa8) == 0)) {
    return 0;
  }
  return *(undefined2 *)(param_1 + 200);
}

