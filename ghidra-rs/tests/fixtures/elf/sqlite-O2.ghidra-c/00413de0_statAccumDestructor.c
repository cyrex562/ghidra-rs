
void statAccumDestructor(long *param_1)

{
  long lVar1;
  
  lVar1 = *param_1;
  if (lVar1 != 0) {
    if (*(long *)(lVar1 + 0x2f8) != 0) {
      measureAllocationSize();
      return;
    }
    if (param_1 < *(long **)(lVar1 + 0x1e8)) {
      if (*(long **)(lVar1 + 0x1d8) <= param_1) {
        *param_1 = *(long *)(lVar1 + 0x1d0);
        *(long **)(lVar1 + 0x1d0) = param_1;
        return;
      }
      if (*(long **)(lVar1 + 0x1e0) <= param_1) {
        *param_1 = *(long *)(lVar1 + 0x1c0);
        *(long **)(lVar1 + 0x1c0) = param_1;
        return;
      }
    }
  }
  sqlite3_free(param_1);
  return;
}

