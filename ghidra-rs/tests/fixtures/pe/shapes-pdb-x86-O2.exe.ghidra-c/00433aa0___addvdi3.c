
long64 __cdecl __addvdi3(long64 param_1,long64 param_2)

{
  code *pcVar1;
  uint uVar2;
  
  uVar2 = (uint)((ulonglong)(param_1 + param_2) >> 0x20);
  if ((int)((param_1._4_4_ ^ uVar2) & (param_2._4_4_ ^ uVar2)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return param_1 + param_2;
}

