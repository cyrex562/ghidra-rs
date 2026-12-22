
void freeP4FuncCtx(long param_1,undefined8 *param_2)

{
  if ((*(byte *)(param_2[1] + 4) & 0x10) != 0) {
    sqlite3DbFreeNN();
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,param_2);
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_00414a18;
        *param_2 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = param_2;
      }
      else {
        *param_2 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = param_2;
      }
      return;
    }
  }
LAB_00414a18:
  sqlite3_free(param_2);
  return;
}

