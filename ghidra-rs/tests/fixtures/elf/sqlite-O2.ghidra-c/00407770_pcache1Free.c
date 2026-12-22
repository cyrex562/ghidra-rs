
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void pcache1Free(undefined8 *param_1)

{
  int iVar1;
  
  if (param_1 == (undefined8 *)0x0) {
    return;
  }
  if ((param_1 < DAT_004db5c8) || (DAT_004db5d0 <= param_1)) {
    iVar1 = (*DAT_004d9198)();
    _DAT_004db8b0 = _DAT_004db8b0 - iVar1;
    sqlite3_free(param_1);
    return;
  }
  DAT_004db8a8 = DAT_004db8a8 + -1;
  *param_1 = DAT_004db5e0;
  DAT_004db5e0 = param_1;
  DAT_004db5e8 = DAT_004db5e8 + 1;
  DAT_004db5ec = (uint)(DAT_004db5e8 < DAT_004db5c4);
  return;
}

