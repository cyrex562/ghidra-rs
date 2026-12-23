
void sqlite3WindowAttach(undefined8 *param_1,long param_2,long param_3)

{
  uint uVar1;
  
  if (param_2 == 0) {
    sqlite3WindowDelete(*param_1,param_3);
    return;
  }
  uVar1 = *(uint *)(param_2 + 4);
  *(long *)(param_2 + 0x40) = param_3;
  *(long *)(param_3 + 0x70) = param_2;
  *(uint *)(param_2 + 4) = uVar1 | 0x1000000;
  if (((uVar1 >> 1 & 1) == 0) || (*(char *)(param_3 + 0x20) == -0x5b)) {
    return;
  }
  sqlite3ErrorMsg(param_1,"DISTINCT is not supported for window functions");
  return;
}

