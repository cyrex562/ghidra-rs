
undefined8 sqlite3_db_release_memory(long param_1)

{
  int iVar1;
  undefined8 *puVar2;
  long lVar3;
  long lVar4;
  
  iVar1 = *(int *)(param_1 + 0x28);
  if (iVar1 < 1) {
    return 0;
  }
  lVar4 = *(long *)(param_1 + 0x20);
  lVar3 = lVar4;
  do {
    puVar2 = *(undefined8 **)(lVar3 + 8);
    if (puVar2 != (undefined8 *)0x0) {
      *(undefined8 *)(puVar2[1] + 8) = *puVar2;
    }
    lVar3 = lVar3 + 0x20;
  } while (lVar3 != (long)iVar1 * 0x20 + lVar4);
  lVar3 = 0;
  while( true ) {
    lVar4 = *(long *)(lVar4 + 8 + lVar3 * 0x20);
    if (lVar4 != 0) {
      (*DAT_004d9268)(*(undefined8 *)(*(long *)(**(long **)(lVar4 + 8) + 0x118) + 0x40));
    }
    lVar3 = lVar3 + 1;
    if (*(int *)(param_1 + 0x28) <= (int)lVar3) break;
    lVar4 = *(long *)(param_1 + 0x20);
  }
  return 0;
}

