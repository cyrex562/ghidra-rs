
long64 __cdecl __negvdi2(long64 param_1)

{
  code *pcVar1;
  
  if (SBORROW8(0,param_1)) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return -param_1;
}

