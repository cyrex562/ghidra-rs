
uint __cdecl __fixunsdfsi(double param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  uVar1 = 0;
  if ((0x3fe < uVar2 && -1 < (longlong)param_1) && (uVar1 = 0xffffffff, 0xffffffdf < uVar2 - 0x41f))
  {
    uVar1 = (uint)(((ulonglong)param_1 & 0xfffffffffffff) + 0x10000000000000 >>
                  (0x33U - (char)((ulonglong)param_1 >> 0x34) & 0x3f));
  }
  return uVar1;
}

