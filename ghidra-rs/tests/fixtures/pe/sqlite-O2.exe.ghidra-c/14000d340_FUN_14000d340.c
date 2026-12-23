
undefined8 FUN_14000d340(undefined8 *param_1,char *param_2)

{
  int iVar1;
  
  if ((((param_2 == (char *)0x0) || ((*(ushort *)(param_1 + 1) & 0xc3bf) != 0x8201)) ||
      (*(char *)((longlong)param_1 + 0xb) != 'p')) ||
     (iVar1 = strcmp((char *)*param_1,param_2), iVar1 != 0)) {
    return 0;
  }
  return param_1[2];
}

