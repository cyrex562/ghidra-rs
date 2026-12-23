
undefined8 sqlite3_next_stmt(long param_1,long param_2)

{
  undefined8 *puVar1;
  
  puVar1 = (undefined8 *)(param_1 + 8);
  if (param_2 != 0) {
    puVar1 = (undefined8 *)(param_2 + 0x10);
  }
  return *puVar1;
}

