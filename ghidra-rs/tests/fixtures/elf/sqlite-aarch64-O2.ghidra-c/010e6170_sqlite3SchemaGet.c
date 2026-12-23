
undefined8 * sqlite3SchemaGet(long param_1,undefined8 *param_2)

{
  long lVar1;
  char cVar2;
  undefined8 *puVar3;
  
  if (param_2 == (undefined8 *)0x0) {
    puVar3 = (undefined8 *)sqlite3Malloc(0x78);
    if (puVar3 == (undefined8 *)0x0) {
LAB_010e6230:
      if ((*(char *)(param_1 + 99) != '\0') || (*(char *)(param_1 + 100) != '\0')) {
        return (undefined8 *)0x0;
      }
      *(undefined1 *)(param_1 + 99) = 1;
      if (0 < *(int *)(param_1 + 0xdc)) {
        *(undefined4 *)(param_1 + 400) = 1;
      }
      *(undefined2 *)(param_1 + 0x19c) = 0;
      *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
      if (*(long *)(param_1 + 0x158) == 0) {
        return (undefined8 *)0x0;
      }
      *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
      return (undefined8 *)0x0;
    }
    puVar3[0xe] = 0;
    puVar3[3] = 0;
    puVar3[2] = 0;
    puVar3[5] = 0;
    puVar3[4] = 0;
    puVar3[7] = 0;
    puVar3[6] = 0;
    puVar3[9] = 0;
    puVar3[8] = 0;
    puVar3[0xb] = 0;
    puVar3[10] = 0;
    puVar3[0xd] = 0;
    puVar3[0xc] = 0;
    puVar3[1] = 0;
    *puVar3 = 0;
    cVar2 = *(char *)(puVar3 + 0xe);
  }
  else {
    lVar1 = param_2[1];
    puVar3 = *(undefined8 **)(lVar1 + 0x48);
    *(undefined8 *)(lVar1 + 8) = *param_2;
    if (puVar3 == (undefined8 *)0x0) {
      puVar3 = (undefined8 *)sqlite3Malloc(0x78);
      if (puVar3 == (undefined8 *)0x0) {
        *(undefined8 *)(lVar1 + 0x48) = 0;
        *(code **)(lVar1 + 0x50) = sqlite3SchemaClear;
        goto LAB_010e6230;
      }
      puVar3[0xe] = 0;
      puVar3[3] = 0;
      puVar3[2] = 0;
      puVar3[5] = 0;
      puVar3[4] = 0;
      puVar3[7] = 0;
      puVar3[6] = 0;
      puVar3[9] = 0;
      puVar3[8] = 0;
      puVar3[0xb] = 0;
      puVar3[10] = 0;
      puVar3[0xd] = 0;
      puVar3[0xc] = 0;
      puVar3[1] = 0;
      *puVar3 = 0;
      *(undefined8 **)(lVar1 + 0x48) = puVar3;
      *(code **)(lVar1 + 0x50) = sqlite3SchemaClear;
    }
    cVar2 = *(char *)(puVar3 + 0xe);
  }
  if (cVar2 == '\0') {
    *(undefined1 *)((long)puVar3 + 0x71) = 1;
    puVar3[0xc] = 0;
    puVar3[0xb] = 0;
    puVar3[10] = 0;
    puVar3[9] = 0;
    puVar3[8] = 0;
    puVar3[7] = 0;
    puVar3[6] = 0;
    puVar3[5] = 0;
    puVar3[4] = 0;
    puVar3[3] = 0;
    puVar3[2] = 0;
    puVar3[1] = 0;
  }
  return puVar3;
}

