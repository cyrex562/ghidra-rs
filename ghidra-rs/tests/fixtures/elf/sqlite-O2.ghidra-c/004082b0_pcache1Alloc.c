
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 * pcache1Alloc(int param_1)

{
  int iVar1;
  undefined8 *puVar2;
  long lVar3;
  
  puVar2 = DAT_004db5e0;
  if ((param_1 <= DAT_004db5bc) && (DAT_004db5e0 != (undefined8 *)0x0)) {
    DAT_004db5e0 = (undefined8 *)*DAT_004db5e0;
    DAT_004db5e8 = DAT_004db5e8 + -1;
    DAT_004db5ec = (uint)(DAT_004db5e8 < DAT_004db5c4);
    if (DAT_004db928 < param_1) {
      DAT_004db928 = (long)param_1;
    }
    DAT_004db8a8 = DAT_004db8a8 + 1;
    if (DAT_004db8f8 < DAT_004db8a8) {
      DAT_004db8f8 = DAT_004db8a8;
    }
    return puVar2;
  }
  lVar3 = (long)param_1;
  puVar2 = (undefined8 *)sqlite3Malloc(lVar3);
  if (puVar2 != (undefined8 *)0x0) {
    iVar1 = (*DAT_004d9198)(puVar2);
    if (DAT_004db928 < lVar3) {
      DAT_004db928 = lVar3;
    }
    _DAT_004db8b0 = iVar1 + _DAT_004db8b0;
    if (DAT_004db900 < _DAT_004db8b0) {
      DAT_004db900 = _DAT_004db8b0;
    }
  }
  return puVar2;
}

