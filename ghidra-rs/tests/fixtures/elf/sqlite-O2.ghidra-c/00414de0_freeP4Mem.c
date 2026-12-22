
void freeP4Mem(long param_1,undefined8 *param_2)

{
  if ((*(int *)(param_2 + 4) != 0) && (param_2[3] != 0)) {
    sqlite3DbFreeNN();
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,param_2);
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_00414e50;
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
LAB_00414e50:
  sqlite3_free(param_2);
  return;
}

