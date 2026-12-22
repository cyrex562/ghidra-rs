
undefined2 sqlite3_column_count(long param_1)

{
  undefined2 uVar1;
  
  uVar1 = 0;
  if (param_1 != 0) {
    uVar1 = *(undefined2 *)(param_1 + 200);
  }
  return uVar1;
}

