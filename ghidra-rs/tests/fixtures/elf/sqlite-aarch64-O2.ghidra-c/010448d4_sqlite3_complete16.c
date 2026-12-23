
ulong sqlite3_complete16(undefined8 param_1)

{
  ulong uVar1;
  undefined8 *puVar2;
  long lVar3;
  
  uVar1 = sqlite3_initialize();
  if ((int)uVar1 != 0) {
    return uVar1;
  }
  puVar2 = (undefined8 *)sqlite3Malloc(0x38);
  if (puVar2 != (undefined8 *)0x0) {
    puVar2[6] = 0;
    puVar2[1] = 0;
    *puVar2 = 0;
    puVar2[3] = 0;
    puVar2[2] = 0;
    puVar2[5] = 0;
    puVar2[4] = 0;
    *(undefined2 *)(puVar2 + 1) = 1;
    sqlite3VdbeMemSetStr(puVar2,param_1,0xffffffffffffffff,2,0);
    if ((((*(ushort *)(puVar2 + 1) ^ 0xffff) & 0x202) == 0) &&
       (*(char *)((long)puVar2 + 10) == '\x01')) {
      lVar3 = puVar2[2];
    }
    else {
      if ((*(ushort *)(puVar2 + 1) & 1) != 0) goto LAB_01044974;
      lVar3 = valueToText(puVar2,1);
    }
    if (lVar3 != 0) {
      uVar1 = sqlite3_complete();
      uVar1 = uVar1 & 0xffffffff;
      goto LAB_01044978;
    }
  }
LAB_01044974:
  uVar1 = 7;
LAB_01044978:
  sqlite3ValueFree(puVar2);
  return uVar1;
}

