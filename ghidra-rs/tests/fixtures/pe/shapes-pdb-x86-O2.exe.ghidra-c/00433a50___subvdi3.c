
long64 __cdecl __subvdi3(long64 param_1,long64 param_2)

{
  code *pcVar1;
  
  if ((int)((param_1._4_4_ ^ (uint)((ulonglong)(param_1 - param_2) >> 0x20)) &
           (param_2._4_4_ ^ param_1._4_4_)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return param_1 - param_2;
}

