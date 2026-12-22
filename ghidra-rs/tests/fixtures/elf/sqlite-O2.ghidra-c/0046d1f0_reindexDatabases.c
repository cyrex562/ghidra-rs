
void reindexDatabases(long *param_1,undefined8 param_2)

{
  long lVar1;
  undefined8 *puVar2;
  int iVar3;
  long lVar4;
  
  lVar1 = *param_1;
  if (0 < *(int *)(lVar1 + 0x28)) {
    lVar4 = *(long *)(lVar1 + 0x20);
    iVar3 = 0;
    do {
      for (puVar2 = *(undefined8 **)(*(long *)(lVar4 + 0x18) + 0x10); puVar2 != (undefined8 *)0x0;
          puVar2 = (undefined8 *)*puVar2) {
        if (*(char *)(puVar2[2] + 0x3f) != '\x01') {
          reindexTable_part_0(param_1,puVar2[2],param_2);
        }
      }
      iVar3 = iVar3 + 1;
      lVar4 = lVar4 + 0x20;
    } while (iVar3 < *(int *)(lVar1 + 0x28));
  }
  return;
}

