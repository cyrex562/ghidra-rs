
undefined8 sqlite3ShadowTableName(undefined8 param_1,char *param_2)

{
  char *pcVar1;
  long lVar2;
  undefined8 uVar3;
  
  pcVar1 = strrchr(param_2,0x5f);
  if (pcVar1 != (char *)0x0) {
    *pcVar1 = '\0';
    lVar2 = sqlite3FindTable(param_1,param_2,0);
    *pcVar1 = '_';
    if ((lVar2 != 0) && (*(char *)(lVar2 + 0x3f) == '\x01')) {
      uVar3 = sqlite3IsShadowTableOf(param_1,lVar2,param_2);
      return uVar3;
    }
  }
  return 0;
}

