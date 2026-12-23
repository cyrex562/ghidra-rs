
uint FUN_180021640(ulonglong param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = (uint)(param_1 >> 0x20);
  uVar2 = uVar1 >> 0x14 & 0x7ff;
  if (uVar2 < 0x3ff) {
    return 0;
  }
  if (uVar2 - 0x41e < 0xffffffe1) {
    return (int)uVar1 >> 0x1f ^ 0x7fffffff;
  }
  uVar2 = (uint)((param_1 & 0xfffffffffffff | 0x10000000000000) >>
                ((ulonglong)(0x33 - (uVar1 >> 0x14)) & 0x3f));
  uVar1 = -uVar2;
  if (-1 < (longlong)param_1) {
    uVar1 = uVar2;
  }
  return uVar1;
}

