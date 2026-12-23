
void FUN_140011cb0(longlong *param_1,int param_2,longlong *param_3,uint param_4)

{
  longlong lVar1;
  
  if (*(char *)(*param_1 + 99) == '\0') {
    if (param_2 < 0) {
      param_2 = (int)param_1[0x13] + -1;
    }
    lVar1 = (longlong)param_2 * 0x18 + param_1[0x12];
    if ((-1 < (int)param_4) || (*(char *)(lVar1 + 1) != '\0')) {
      FUN_1400537b0(param_1,lVar1,param_3,param_4);
      return;
    }
    if (param_4 == 0xfffffffd) {
      *(int *)(lVar1 + 0x10) = (int)param_3;
      *(undefined1 *)(lVar1 + 1) = 0xfd;
      return;
    }
    if (param_3 != (longlong *)0x0) {
      *(longlong **)(lVar1 + 0x10) = param_3;
      *(char *)(lVar1 + 1) = (char)param_4;
      if (param_4 == 0xfffffff4) {
        *(int *)(param_3 + 3) = (int)param_3[3] + 1;
        return;
      }
    }
  }
  else if (param_4 != 0xfffffff4) {
    FUN_14002fc30(*param_1,param_4,param_3);
    return;
  }
  return;
}

