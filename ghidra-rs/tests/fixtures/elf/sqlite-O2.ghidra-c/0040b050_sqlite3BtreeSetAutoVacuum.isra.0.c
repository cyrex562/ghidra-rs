
undefined8 sqlite3BtreeSetAutoVacuum_isra_0(undefined8 param_1,long param_2,int param_3)

{
  *(undefined8 *)(param_2 + 8) = param_1;
  if (((*(byte *)(param_2 + 0x28) & 2) == 0) || ((bool)*(char *)(param_2 + 0x21) == (param_3 != 0)))
  {
    *(ushort *)(param_2 + 0x21) = CONCAT11(param_3 == 2,param_3 != 0);
    return 0;
  }
  return 8;
}

