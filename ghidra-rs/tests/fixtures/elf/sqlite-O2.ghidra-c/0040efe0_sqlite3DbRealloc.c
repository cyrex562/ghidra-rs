
ulong sqlite3DbRealloc(long param_1,ulong param_2,ulong param_3)

{
  ulong uVar1;
  
  if (param_2 == 0) {
    uVar1 = sqlite3DbMallocRawNN(param_1,param_3);
    return uVar1;
  }
  if (param_2 < *(ulong *)(param_1 + 0x1e8)) {
    if (param_2 < *(ulong *)(param_1 + 0x1d8)) {
      if ((*(ulong *)(param_1 + 0x1e0) <= param_2) && (param_3 <= *(ushort *)(param_1 + 0x19e))) {
        return param_2;
      }
    }
    else if (param_3 < 0x81) {
      return param_2;
    }
  }
  uVar1 = dbReallocFinish();
  return uVar1;
}

