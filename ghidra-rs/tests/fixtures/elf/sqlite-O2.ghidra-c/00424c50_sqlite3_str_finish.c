
undefined8 sqlite3_str_finish(undefined1 *param_1)

{
  undefined8 uVar1;
  
  if ((param_1 == (undefined1 *)0x0) || (param_1 == sqlite3OomStr)) {
    return 0;
  }
  uVar1 = 0;
  if (*(long *)(param_1 + 8) != 0) {
    *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)*(uint *)(param_1 + 0x18)) = 0;
    if ((*(int *)(param_1 + 0x14) == 0) || ((param_1[0x1d] & 4) != 0)) {
      uVar1 = *(undefined8 *)(param_1 + 8);
    }
    else {
      uVar1 = strAccumFinishRealloc();
    }
  }
  sqlite3_free(param_1);
  return uVar1;
}

