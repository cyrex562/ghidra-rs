
undefined8 sqlite3_expanded_sql(long param_1)

{
  undefined8 uVar1;
  
  if ((param_1 == 0) || (*(long *)(param_1 + 0xf8) == 0)) {
    return 0;
  }
  uVar1 = sqlite3VdbeExpandSql();
  return uVar1;
}

