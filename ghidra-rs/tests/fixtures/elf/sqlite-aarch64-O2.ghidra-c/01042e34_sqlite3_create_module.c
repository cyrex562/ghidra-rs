
undefined8 sqlite3_create_module(long param_1)

{
  undefined8 uVar1;
  
  sqlite3VtabCreateModule();
  if (*(char *)(param_1 + 99) == '\0') {
    return 0;
  }
  uVar1 = apiHandleError(param_1,0);
  return uVar1;
}

