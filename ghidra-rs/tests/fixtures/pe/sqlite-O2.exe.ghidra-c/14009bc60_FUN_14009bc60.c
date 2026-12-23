
void FUN_14009bc60(undefined8 *param_1,char *param_2,char param_3)

{
  char *pcVar1;
  
  while (param_2 != (char *)0x0) {
    pcVar1 = param_2;
    while ((*(uint *)(pcVar1 + 4) & 0x41000) != 0) {
      if ((*(uint *)(pcVar1 + 4) & 0x40000) == 0) {
        pcVar1 = pcVar1 + 0x10;
      }
      else {
        pcVar1 = (char *)(*(longlong *)(pcVar1 + 0x20) + 8);
      }
      pcVar1 = *(char **)pcVar1;
      if (pcVar1 == (char *)0x0) goto LAB_14009bccf;
    }
    *(char *)(param_1 + 2) = param_3;
    if (*pcVar1 != param_3) {
      FUN_1400a15c0(param_1,param_2,0);
      return;
    }
    FUN_14009bc60(param_1,*(char **)(pcVar1 + 0x10),param_3);
    param_2 = *(char **)(pcVar1 + 0x18);
  }
LAB_14009bccf:
  *(char *)(param_1 + 2) = param_3;
  return;
}

