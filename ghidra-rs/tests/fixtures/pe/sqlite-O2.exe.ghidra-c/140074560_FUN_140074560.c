
void FUN_140074560(longlong *param_1,int param_2,int param_3,char param_4,undefined8 param_5)

{
  if ((param_2 == 1) ||
     (*(char *)(*(longlong *)(*(longlong *)(*param_1 + 0x20) + 8 + (longlong)param_2 * 0x20) + 0x11)
      == '\0')) {
    return;
  }
  FUN_1400745f0(param_1,param_2,param_3,param_4,param_5);
  return;
}

