
undefined8 * sqlite3SchemaGet(undefined8 param_1,undefined8 *param_2)

{
  char cVar1;
  long lVar2;
  undefined8 *puVar3;
  ulong uVar4;
  undefined8 *puVar5;
  byte bVar6;
  
  bVar6 = 0;
  if (param_2 == (undefined8 *)0x0) {
    puVar3 = (undefined8 *)sqlite3Malloc(0x78);
    if (puVar3 == (undefined8 *)0x0) {
LAB_0041ff83:
      sqlite3OomFault(param_1);
      return (undefined8 *)0x0;
    }
    *puVar3 = 0;
    puVar3[0xe] = 0;
    puVar5 = (undefined8 *)((ulong)(puVar3 + 1) & 0xfffffffffffffff8);
    for (uVar4 = (ulong)(((int)puVar3 -
                         (int)(undefined8 *)((ulong)(puVar3 + 1) & 0xfffffffffffffff8)) + 0x78U >> 3
                        ); uVar4 != 0; uVar4 = uVar4 - 1) {
      *puVar5 = 0;
      puVar5 = puVar5 + (ulong)bVar6 * -2 + 1;
    }
  }
  else {
    lVar2 = param_2[1];
    puVar3 = *(undefined8 **)(lVar2 + 0x48);
    *(undefined8 *)(lVar2 + 8) = *param_2;
    if (puVar3 == (undefined8 *)0x0) {
      puVar3 = (undefined8 *)sqlite3Malloc(0x78);
      if (puVar3 == (undefined8 *)0x0) {
        *(undefined8 *)(lVar2 + 0x48) = 0;
        *(code **)(lVar2 + 0x50) = sqlite3SchemaClear;
        goto LAB_0041ff83;
      }
      *puVar3 = 0;
      puVar3[0xe] = 0;
      puVar5 = (undefined8 *)((ulong)(puVar3 + 1) & 0xfffffffffffffff8);
      for (uVar4 = (ulong)(((int)puVar3 -
                           (int)(undefined8 *)((ulong)(puVar3 + 1) & 0xfffffffffffffff8)) + 0x78U >>
                          3); uVar4 != 0; uVar4 = uVar4 - 1) {
        *puVar5 = 0;
        puVar5 = puVar5 + (ulong)bVar6 * -2 + 1;
      }
      *(undefined8 **)(lVar2 + 0x48) = puVar3;
      *(code **)(lVar2 + 0x50) = sqlite3SchemaClear;
      cVar1 = *(char *)(puVar3 + 0xe);
    }
    else {
      cVar1 = *(char *)(puVar3 + 0xe);
    }
    if (cVar1 != '\0') {
      return puVar3;
    }
  }
  puVar3[1] = 0;
  puVar3[4] = 0;
  puVar3[7] = 0;
  puVar3[10] = 0;
  *(undefined1 *)((long)puVar3 + 0x71) = 1;
  *(undefined1 (*) [16])(puVar3 + 2) = (undefined1  [16])0x0;
  *(undefined1 (*) [16])(puVar3 + 5) = (undefined1  [16])0x0;
  *(undefined1 (*) [16])(puVar3 + 8) = (undefined1  [16])0x0;
  *(undefined1 (*) [16])(puVar3 + 0xb) = (undefined1  [16])0x0;
  return puVar3;
}

