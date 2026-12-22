
undefined8
sqlite3_create_collation16
          (long param_1,undefined8 param_2,undefined1 param_3,undefined8 param_4,undefined8 param_5)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  
  lVar2 = sqlite3Utf16to8_constprop_0(param_1,param_2,0xffffffff);
  if (lVar2 == 0) {
    if (*(char *)(param_1 + 99) == '\0') {
      return 0;
    }
    iVar1 = 0;
  }
  else {
    iVar1 = createCollation(param_1,lVar2,param_3,param_4,param_5,0);
    sqlite3DbFreeNN(param_1,lVar2);
    if ((*(char *)(param_1 + 99) == '\0') && (iVar1 == 0)) {
      return 0;
    }
  }
  uVar3 = apiHandleError(param_1,iVar1);
  return uVar3;
}

