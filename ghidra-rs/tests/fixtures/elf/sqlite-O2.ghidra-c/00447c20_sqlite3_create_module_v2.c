
ulong sqlite3_create_module_v2
                (long param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,code *param_5
                )

{
  ulong uVar1;
  
  sqlite3VtabCreateModule();
  uVar1 = 0;
  if (*(char *)(param_1 + 99) != '\0') {
    uVar1 = apiHandleError(param_1,0);
    if (((int)uVar1 != 0) && (param_5 != (code *)0x0)) {
      (*param_5)(param_4);
      return uVar1 & 0xffffffff;
    }
  }
  return uVar1;
}

