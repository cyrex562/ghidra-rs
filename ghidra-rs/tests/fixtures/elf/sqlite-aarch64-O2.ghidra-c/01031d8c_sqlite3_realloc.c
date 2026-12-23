
undefined8 sqlite3_realloc(undefined8 param_1,uint param_2)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    uVar2 = sqlite3Realloc(param_1,param_2 & ((int)param_2 >> 0x1f ^ 0xffffffffU));
    return uVar2;
  }
  return 0;
}

