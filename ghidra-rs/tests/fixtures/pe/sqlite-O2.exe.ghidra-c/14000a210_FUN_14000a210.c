
undefined8 FUN_14000a210(char *param_1)

{
  char *pcVar1;
  
  do {
    do {
      pcVar1 = param_1;
      param_1 = pcVar1 + -1;
    } while (*param_1 != '\0');
  } while (((pcVar1[-2] != '\0') || (pcVar1[-3] != '\0')) || (pcVar1[-4] != '\0'));
  return *(undefined8 *)(*(longlong *)(pcVar1 + -0xc) + 0x48);
}

