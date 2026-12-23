
undefined8 sqlite3_create_collation_v2(long param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = createCollation();
  if ((iVar1 == 0) && (*(char *)(param_1 + 99) == '\0')) {
    return 0;
  }
  uVar2 = apiHandleError(param_1,iVar1);
  return uVar2;
}

