
void vdbeMemClear(long param_1)

{
  int iVar1;
  
  if ((*(byte *)(param_1 + 9) & 0x24) == 0) {
    iVar1 = *(int *)(param_1 + 0x20);
  }
  else {
    vdbeMemClearExternAndSetNull();
    iVar1 = *(int *)(param_1 + 0x20);
  }
  if (iVar1 == 0) {
    *(undefined8 *)(param_1 + 0x10) = 0;
    return;
  }
  sqlite3DbFreeNN(*(undefined8 *)(param_1 + 0x28),*(undefined8 *)(param_1 + 0x18));
  *(undefined4 *)(param_1 + 0x20) = 0;
  *(undefined8 *)(param_1 + 0x10) = 0;
  return;
}

