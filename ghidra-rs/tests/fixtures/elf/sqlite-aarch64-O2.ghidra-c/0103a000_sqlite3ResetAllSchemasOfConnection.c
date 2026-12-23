
void sqlite3ResetAllSchemasOfConnection(long param_1)

{
  long lVar1;
  ulong uVar2;
  undefined8 *puVar3;
  ulong uVar4;
  undefined8 *puVar5;
  long lVar6;
  long lVar7;
  
  uVar2 = (ulong)*(uint *)(param_1 + 0x28);
  if (0 < (int)*(uint *)(param_1 + 0x28)) {
    puVar3 = (undefined8 *)(*(long *)(param_1 + 0x20) + 8);
    uVar4 = uVar2;
    do {
      puVar5 = (undefined8 *)*puVar3;
      if (puVar5 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar5[1] + 8) = *puVar5;
      }
      uVar4 = uVar4 - 1;
      puVar3 = puVar3 + 4;
    } while (uVar4 != 0);
    lVar6 = 0;
    lVar7 = 0x18;
    do {
      lVar1 = *(long *)(*(long *)(param_1 + 0x20) + lVar7);
      if (lVar1 != 0) {
        if (*(int *)(param_1 + 0x48) == 0) {
          sqlite3SchemaClear();
          uVar2 = (ulong)*(uint *)(param_1 + 0x28);
        }
        else {
          *(ushort *)(lVar1 + 0x72) = *(ushort *)(lVar1 + 0x72) | 8;
        }
      }
      lVar6 = lVar6 + 1;
      lVar7 = lVar7 + 0x20;
    } while (lVar6 < (int)uVar2);
  }
  lVar6 = *(long *)(param_1 + 0x240);
  *(uint *)(param_1 + 0x2c) = *(uint *)(param_1 + 0x2c) & 0xffffffee;
  if (lVar6 != 0) {
    lVar7 = *(long *)(param_1 + 8);
    *(undefined8 *)(param_1 + 0x240) = 0;
    for (; lVar7 != 0; lVar7 = *(long *)(lVar7 + 0x10)) {
      *(ushort *)(lVar7 + 0xce) = *(ushort *)(lVar7 + 0xce) & 0xfffc | 1;
    }
    do {
      lVar6 = *(long *)(lVar6 + 0x28);
      sqlite3VtabUnlock();
    } while (lVar6 != 0);
  }
  if (*(int *)(param_1 + 0x48) == 0) {
    sqlite3CollapseDatabaseArray(param_1);
    return;
  }
  return;
}

