
undefined8 sqlite3_create_collation_v2(long param_1,undefined8 param_2,undefined1 param_3)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = createCollation(param_1,param_2,param_3);
  if ((*(char *)(param_1 + 99) == '\0') && (iVar1 == 0)) {
    return 0;
  }
  uVar2 = apiHandleError(param_1,iVar1);
  return uVar2;
}

