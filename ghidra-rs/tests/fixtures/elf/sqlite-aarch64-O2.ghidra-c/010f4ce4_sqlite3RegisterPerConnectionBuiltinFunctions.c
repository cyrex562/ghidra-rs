
void sqlite3RegisterPerConnectionBuiltinFunctions(long param_1)

{
  int iVar1;
  long lVar2;
  
  lVar2 = sqlite3FindFunction(param_1,"MATCH",2,1,0);
  if (lVar2 == 0) {
    lVar2 = sqlite3_mprintf("MATCH");
    if ((lVar2 != 0) &&
       (iVar1 = createFunctionApi(param_1,"MATCH",2,1,lVar2,sqlite3InvalidFunction,0,0,0,0,
                                  sqlite3_free), iVar1 != 7)) {
      return;
    }
    if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0')) {
      *(undefined1 *)(param_1 + 99) = 1;
      if (0 < *(int *)(param_1 + 0xdc)) {
        *(undefined4 *)(param_1 + 400) = 1;
      }
      *(undefined2 *)(param_1 + 0x19c) = 0;
      *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
      if (*(long *)(param_1 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
      }
    }
  }
  return;
}

