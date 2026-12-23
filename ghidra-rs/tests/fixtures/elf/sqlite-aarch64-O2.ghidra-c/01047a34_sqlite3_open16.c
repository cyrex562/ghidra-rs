
ulong sqlite3_open16(undefined *param_1,long *param_2)

{
  undefined *puVar1;
  uint uVar2;
  ulong uVar3;
  undefined8 *puVar4;
  long lVar5;
  
  *param_2 = 0;
  uVar3 = sqlite3_initialize();
  if ((int)uVar3 != 0) {
    return uVar3;
  }
  puVar4 = (undefined8 *)sqlite3Malloc(0x38);
  if (puVar4 != (undefined8 *)0x0) {
    puVar1 = &DAT_01007b54;
    if (param_1 != (undefined *)0x0) {
      puVar1 = param_1;
    }
    puVar4[6] = 0;
    puVar4[1] = 0;
    *puVar4 = 0;
    puVar4[3] = 0;
    puVar4[2] = 0;
    puVar4[5] = 0;
    puVar4[4] = 0;
    *(undefined2 *)(puVar4 + 1) = 1;
    sqlite3VdbeMemSetStr(puVar4,puVar1,0xffffffffffffffff,2,0);
    if ((((*(ushort *)(puVar4 + 1) ^ 0xffff) & 0x202) == 0) &&
       (*(char *)((long)puVar4 + 10) == '\x01')) {
      lVar5 = puVar4[2];
    }
    else {
      if ((*(ushort *)(puVar4 + 1) & 1) != 0) goto LAB_01047b20;
      lVar5 = valueToText(puVar4,1);
    }
    if (lVar5 != 0) {
      uVar2 = openDatabase(lVar5,param_2,6,0);
      if (uVar2 == 0) {
        lVar5 = *(long *)(*(long *)(*param_2 + 0x20) + 0x18);
        if ((*(ushort *)(lVar5 + 0x72) & 1) == 0) {
          uVar2 = 0;
          *(undefined1 *)(*param_2 + 0x60) = 2;
          *(undefined1 *)(lVar5 + 0x71) = 2;
        }
        else {
          uVar2 = 0;
        }
      }
      goto LAB_01047b24;
    }
  }
LAB_01047b20:
  uVar2 = 7;
LAB_01047b24:
  sqlite3ValueFree(puVar4);
  return (ulong)(uVar2 & 0xff);
}

