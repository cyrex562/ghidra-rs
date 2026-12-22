
undefined4 pragmaVtabNext(long param_1)

{
  int iVar1;
  undefined4 uVar2;
  
  *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + 1;
  iVar1 = sqlite3_step(*(undefined8 *)(param_1 + 8));
  uVar2 = 0;
  if (iVar1 != 100) {
    uVar2 = sqlite3_finalize(*(undefined8 *)(param_1 + 8));
    *(undefined8 *)(param_1 + 8) = 0;
    sqlite3_finalize(0);
    *(undefined8 *)(param_1 + 8) = 0;
    sqlite3_free(*(undefined8 *)(param_1 + 0x18));
    *(undefined8 *)(param_1 + 0x18) = 0;
    sqlite3_free(*(undefined8 *)(param_1 + 0x20));
    *(undefined8 *)(param_1 + 0x20) = 0;
  }
  return uVar2;
}

