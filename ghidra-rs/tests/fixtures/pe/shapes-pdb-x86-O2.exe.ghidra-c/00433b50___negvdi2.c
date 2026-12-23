
long64 __cdecl __negvdi2(long64 param_1)

{
  code *pcVar1;
  
  if (param_1 == -0x8000000000000000) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return CONCAT44(-(uint)((int)param_1 != 0) - param_1._4_4_,-(int)param_1);
}

