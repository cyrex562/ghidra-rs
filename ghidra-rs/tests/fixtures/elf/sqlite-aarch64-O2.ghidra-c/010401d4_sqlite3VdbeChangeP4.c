
void sqlite3VdbeChangeP4(long *param_1,int param_2,long param_3,int param_4)

{
  long lVar1;
  
  if (*(char *)(*param_1 + 99) == '\0') {
    if (param_2 < 0) {
      param_2 = (int)param_1[0x13] + -1;
    }
    lVar1 = param_1[0x12] + (long)param_2 * 0x18;
    if ((-1 < param_4) || (*(char *)(lVar1 + 1) != '\0')) {
      vdbeChangeP4Full();
      return;
    }
    if (param_4 == -3) {
      *(int *)(lVar1 + 0x10) = (int)param_3;
      *(undefined1 *)(lVar1 + 1) = 0xfd;
      return;
    }
    if (param_3 != 0) {
      *(long *)(lVar1 + 0x10) = param_3;
      *(char *)(lVar1 + 1) = (char)param_4;
      if (param_4 == -0xc) {
        *(int *)(param_3 + 0x18) = *(int *)(param_3 + 0x18) + 1;
        return;
      }
    }
  }
  else if (param_4 != -0xc) {
    freeP4(*param_1,param_4);
    return;
  }
  return;
}

