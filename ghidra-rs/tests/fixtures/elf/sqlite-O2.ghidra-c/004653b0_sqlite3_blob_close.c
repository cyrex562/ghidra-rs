
undefined8 sqlite3_blob_close(long param_1)

{
  undefined8 uVar1;
  
  if (param_1 == 0) {
    return 0;
  }
  uVar1 = *(undefined8 *)(param_1 + 0x18);
  sqlite3DbFreeNN(*(undefined8 *)(param_1 + 0x20),param_1);
  uVar1 = sqlite3_finalize(uVar1);
  return uVar1;
}

