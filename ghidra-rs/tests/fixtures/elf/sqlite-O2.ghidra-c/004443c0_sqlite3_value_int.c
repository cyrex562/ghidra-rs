
ulong sqlite3_value_int(uint *param_1)

{
  uint uVar1;
  ulong uVar2;
  
  uVar1 = param_1[2];
  if ((uVar1 & 0x24) != 0) {
    return (ulong)*param_1;
  }
  if ((uVar1 & 8) == 0) {
    uVar2 = 0;
    if (((uVar1 & 0x12) != 0) && (*(long *)(param_1 + 4) != 0)) {
      uVar2 = memIntValue_isra_0(*(undefined1 *)((long)param_1 + 10),param_1[3]);
      return uVar2;
    }
  }
  else {
    uVar2 = doubleToInt64(*(undefined8 *)param_1);
  }
  return uVar2;
}

