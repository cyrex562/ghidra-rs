
long64 __cdecl __absvdi2(long64 param_1)

{
  code *pcVar1;
  uint uVar2;
  int iVar3;
  
  uVar2 = (int)param_1._4_4_ >> 0x1f;
  iVar3 = ((param_1._4_4_ ^ uVar2) - uVar2) - (uint)(((uint)param_1 ^ uVar2) < uVar2);
  if (iVar3 < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return CONCAT44(iVar3,((uint)param_1 ^ uVar2) - uVar2);
}

