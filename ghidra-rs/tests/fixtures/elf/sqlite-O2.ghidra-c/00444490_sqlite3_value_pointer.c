
undefined8 sqlite3_value_pointer(undefined8 *param_1,char *param_2)

{
  int iVar1;
  undefined8 uVar2;
  
  if ((((*(ushort *)(param_1 + 1) & 0xc3bf) != 0x8201) || (param_2 == (char *)0x0)) ||
     (*(char *)((long)param_1 + 0xb) != 'p')) {
    return 0;
  }
  iVar1 = strcmp((char *)*param_1,param_2);
  uVar2 = 0;
  if (iVar1 == 0) {
    uVar2 = param_1[2];
  }
  return uVar2;
}

