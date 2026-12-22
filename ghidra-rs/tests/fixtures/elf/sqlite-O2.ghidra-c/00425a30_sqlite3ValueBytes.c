
ulong sqlite3ValueBytes(int *param_1,char param_2)

{
  ushort uVar1;
  ulong uVar2;
  
  uVar1 = *(ushort *)(param_1 + 2);
  if (((uVar1 & 2) != 0) && (*(char *)((long)param_1 + 10) == param_2)) {
    return (ulong)(uint)param_1[3];
  }
  if ((uVar1 & 0x10) == 0) {
    uVar2 = 0;
    if ((uVar1 & 1) == 0) {
      uVar2 = valueBytes(param_1,param_2);
      return uVar2;
    }
  }
  else {
    uVar2 = (ulong)(uint)param_1[3];
    if ((uVar1 & 0x4000) != 0) {
      uVar2 = (ulong)(uint)(param_1[3] + *param_1);
    }
  }
  return uVar2;
}

