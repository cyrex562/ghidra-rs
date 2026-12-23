
int __fixdfsi(double param_1)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  
  uVar2 = (uint)((ulonglong)param_1 >> 0x20);
  uVar3 = uVar2 >> 0x14 & 0x7ff;
  if (uVar3 < 0x3ff) {
    return 0;
  }
  if (uVar3 - 0x41e < 0xffffffe1) {
    return (int)uVar2 >> 0x1f ^ 0x7fffffff;
  }
  iVar4 = (int)(((ulonglong)param_1 & 0xfffffffffffff | 0x10000000000000) >>
               ((ulonglong)(0x33 - (uVar2 >> 0x14)) & 0x3f));
  iVar1 = -iVar4;
  if (-1 < (longlong)param_1) {
    iVar1 = iVar4;
  }
  return iVar1;
}

