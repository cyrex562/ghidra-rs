
void sqlite3_value_free(undefined8 *param_1)

{
  long lVar1;
  
  if (param_1 == (undefined8 *)0x0) {
    return;
  }
  if (((*(byte *)((long)param_1 + 9) & 0x24) != 0) || (*(int *)(param_1 + 4) != 0)) {
    vdbeMemClear();
  }
  lVar1 = param_1[5];
  if (lVar1 != 0) {
    if (*(long *)(lVar1 + 0x2f8) != 0) {
      measureAllocationSize(lVar1,param_1);
      return;
    }
    if (param_1 < *(undefined8 **)(lVar1 + 0x1e8)) {
      if (param_1 < *(undefined8 **)(lVar1 + 0x1d8)) {
        if (param_1 < *(undefined8 **)(lVar1 + 0x1e0)) goto LAB_004446d7;
        *param_1 = *(undefined8 *)(lVar1 + 0x1c0);
        *(undefined8 **)(lVar1 + 0x1c0) = param_1;
      }
      else {
        *param_1 = *(undefined8 *)(lVar1 + 0x1d0);
        *(undefined8 **)(lVar1 + 0x1d0) = param_1;
      }
      return;
    }
  }
LAB_004446d7:
  sqlite3_free();
  return;
}

