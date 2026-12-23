
long sqlite3GetVdbe(long *param_1)

{
  long lVar1;
  
  if (param_1[2] != 0) {
    return param_1[2];
  }
  if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
    *(undefined1 *)((long)param_1 + 0x23) = 1;
    lVar1 = sqlite3VdbeCreate();
    return lVar1;
  }
  lVar1 = sqlite3VdbeCreate();
  return lVar1;
}

