
undefined4 sqlite3_blob_bytes(undefined4 *param_1)

{
  undefined4 uVar1;
  
  uVar1 = 0;
  if (param_1 != (undefined4 *)0x0) {
    if (*(long *)(param_1 + 6) == 0) {
      return 0;
    }
    uVar1 = *param_1;
  }
  return uVar1;
}

