
int __cdecl __fixdfsi(double param_1)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  
  uVar2 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  iVar1 = 0;
  if (0x3fe < uVar2) {
    if (uVar2 - 0x41e < 0xffffffe1) {
      return ((longlong)param_1 < 0) + 0x7fffffff;
    }
    iVar3 = (int)(((ulonglong)param_1 & 0xfffffffffffff) + 0x10000000000000 >>
                 (0x33U - (char)((ulonglong)param_1 >> 0x34) & 0x3f));
    iVar1 = -iVar3;
    if (-1 < (longlong)param_1) {
      iVar1 = iVar3;
    }
  }
  return iVar1;
}

