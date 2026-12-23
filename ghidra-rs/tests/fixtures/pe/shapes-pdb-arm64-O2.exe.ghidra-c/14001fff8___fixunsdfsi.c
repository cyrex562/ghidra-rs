
uint __fixunsdfsi(double param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar2 = 0;
  if ((-1 < (longlong)param_1) &&
     (uVar1 = (uint)((ulonglong)param_1 >> 0x20), uVar3 = uVar1 >> 0x14 & 0x7ff, 0x3fe < uVar3)) {
    if (0xffffffdf < uVar3 - 0x41f) {
      return (uint)(((ulonglong)param_1 & 0xfffffffffffff | 0x10000000000000) >>
                   ((ulonglong)(0x33 - (uVar1 >> 0x14)) & 0x3f));
    }
    uVar2 = 0xffffffff;
  }
  return uVar2;
}

