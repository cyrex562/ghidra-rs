
void sqlite3DbFree(long param_1,undefined8 *param_2)

{
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize();
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (*(undefined8 **)(param_1 + 0x1d8) <= param_2) {
        *param_2 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = param_2;
        return;
      }
      if (*(undefined8 **)(param_1 + 0x1e0) <= param_2) {
        *param_2 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = param_2;
        return;
      }
    }
  }
  sqlite3_free(param_2);
  return;
}

