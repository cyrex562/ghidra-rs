
undefined8
sqlite3_create_function16
          (long param_1,undefined8 param_2,undefined4 param_3,undefined4 param_4,undefined8 param_5,
          undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  
  lVar2 = sqlite3Utf16to8_constprop_0(param_1,param_2,0xffffffff);
  iVar1 = sqlite3CreateFunc(param_1,lVar2,param_3,param_4,param_5,param_6,param_7,param_8,0,0,0);
  if (lVar2 != 0) {
    sqlite3DbFreeNN(param_1,lVar2);
  }
  if ((*(char *)(param_1 + 99) == '\0') && (iVar1 == 0)) {
    return 0;
  }
  uVar3 = apiHandleError(param_1,iVar1);
  return uVar3;
}

