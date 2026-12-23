
undefined8 sqlite3_str_finish(undefined1 *param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  uVar2 = 0;
  if ((param_1 != (undefined1 *)0x0) && (param_1 != sqlite3OomStr)) {
    if ((*(long *)(param_1 + 8) == 0) ||
       ((*(undefined1 *)(*(long *)(param_1 + 8) + (ulong)*(uint *)(param_1 + 0x18)) = 0,
        *(int *)(param_1 + 0x14) == 0 || (((byte)param_1[0x1d] >> 2 & 1) != 0)))) {
      uVar2 = *(undefined8 *)(param_1 + 8);
    }
    else {
      uVar2 = strAccumFinishRealloc();
    }
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(param_1);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(param_1);
  }
  return uVar2;
}

