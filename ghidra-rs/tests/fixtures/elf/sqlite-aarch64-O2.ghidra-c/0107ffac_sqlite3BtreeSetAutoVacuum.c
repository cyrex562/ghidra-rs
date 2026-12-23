
undefined8 sqlite3BtreeSetAutoVacuum(undefined8 *param_1,int param_2)

{
  long lVar1;
  
  lVar1 = param_1[1];
  *(undefined8 *)(lVar1 + 8) = *param_1;
  if (((*(byte *)(lVar1 + 0x28) >> 1 & 1) == 0) || ((bool)*(char *)(lVar1 + 0x21) == (param_2 != 0))
     ) {
    *(bool *)(lVar1 + 0x21) = param_2 != 0;
    *(bool *)(lVar1 + 0x22) = param_2 == 2;
    return 0;
  }
  return 8;
}

