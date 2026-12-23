
ulong sqlite3_value_bytes16(int *param_1)

{
  ushort uVar1;
  ulong uVar2;
  uint uVar3;
  
  uVar1 = *(ushort *)(param_1 + 2);
  if (((uVar1 >> 1 & 1) != 0) && (*(char *)((long)param_1 + 10) == '\x02')) {
    return (ulong)(uint)param_1[3];
  }
  if ((uVar1 >> 4 & 1) == 0) {
    if ((uVar1 & 1) == 0) {
      uVar2 = valueBytes(param_1,2);
      return uVar2;
    }
    uVar3 = 0;
  }
  else {
    uVar3 = param_1[3];
    if ((uVar1 >> 0xe & 1) != 0) {
      return (ulong)(*param_1 + uVar3);
    }
  }
  return (ulong)uVar3;
}

