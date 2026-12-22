
undefined8 sqlite3BtreePrevious(char *param_1)

{
  undefined8 uVar1;
  
  param_1[1] = param_1[1] & 0xf1;
  param_1[0x46] = '\0';
  param_1[0x47] = '\0';
  if (((*param_1 == '\0') && (*(short *)(param_1 + 0x56) != 0)) &&
     (*(char *)(*(long *)(param_1 + 0x88) + 8) != '\0')) {
    *(short *)(param_1 + 0x56) = *(short *)(param_1 + 0x56) + -1;
    return 0;
  }
  uVar1 = btreePrevious_constprop_0();
  return uVar1;
}

