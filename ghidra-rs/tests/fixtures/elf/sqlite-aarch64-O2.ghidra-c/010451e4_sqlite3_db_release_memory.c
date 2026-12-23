
undefined8 sqlite3_db_release_memory(long param_1)

{
  ulong uVar1;
  undefined8 *puVar2;
  long lVar3;
  ulong uVar4;
  undefined8 *puVar5;
  long lVar6;
  long lVar7;
  
  uVar1 = (ulong)*(uint *)(param_1 + 0x28);
  if (0 < (int)*(uint *)(param_1 + 0x28)) {
    puVar2 = (undefined8 *)(*(long *)(param_1 + 0x20) + 8);
    uVar4 = uVar1;
    do {
      puVar5 = (undefined8 *)*puVar2;
      if (puVar5 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar5[1] + 8) = *puVar5;
      }
      uVar4 = uVar4 - 1;
      puVar2 = puVar2 + 4;
    } while (uVar4 != 0);
    lVar6 = 0;
    lVar7 = 8;
    do {
      lVar3 = *(long *)(*(long *)(param_1 + 0x20) + lVar7);
      if (lVar3 != 0) {
        (*DAT_01118650)(*(undefined8 *)(*(long *)(**(long **)(lVar3 + 8) + 0x118) + 0x40));
        uVar1 = (ulong)*(uint *)(param_1 + 0x28);
      }
      lVar6 = lVar6 + 1;
      lVar7 = lVar7 + 0x20;
    } while (lVar6 < (int)uVar1);
  }
  return 0;
}

