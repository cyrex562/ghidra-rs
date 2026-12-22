
undefined8 sqlite3_transfer_bindings(long param_1,long param_2)

{
  if (*(short *)(param_1 + 0x20) != *(short *)(param_2 + 0x20)) {
    return 1;
  }
  if (*(int *)(param_2 + 0x11c) != 0) {
    *(byte *)(param_2 + 0xce) = *(byte *)(param_2 + 0xce) & 0xfc | 1;
  }
  if (*(int *)(param_1 + 0x11c) != 0) {
    *(byte *)(param_1 + 0xce) = *(byte *)(param_1 + 0xce) & 0xfc | 1;
  }
  sqlite3TransferBindings_isra_0();
  return 0;
}

