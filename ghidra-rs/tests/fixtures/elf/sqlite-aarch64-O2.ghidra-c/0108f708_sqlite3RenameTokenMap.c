
undefined8 sqlite3RenameTokenMap(long *param_1,undefined8 param_2,undefined8 *param_3)

{
  undefined8 *puVar1;
  long lVar2;
  undefined8 uVar3;
  
  if (*(char *)((long)param_1 + 0x10c) != '\x03') {
    if (*param_1 == 0) {
      puVar1 = (undefined8 *)sqlite3Malloc(0x20);
    }
    else {
      puVar1 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x20);
    }
    if (puVar1 != (undefined8 *)0x0) {
      puVar1[2] = 0;
      puVar1[3] = 0;
      *puVar1 = param_2;
      puVar1[1] = 0;
      uVar3 = *param_3;
      puVar1[2] = param_3[1];
      puVar1[1] = uVar3;
      lVar2 = param_1[0x31];
      param_1[0x31] = (long)puVar1;
      puVar1[3] = lVar2;
    }
  }
  return param_2;
}

