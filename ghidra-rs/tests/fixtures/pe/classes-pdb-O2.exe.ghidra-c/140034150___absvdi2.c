
long64 __cdecl __absvdi2(long64 param_1)

{
  code *pcVar1;
  longlong lVar2;
  
  lVar2 = -param_1;
  if (-param_1 < 0) {
    lVar2 = param_1;
  }
  if (lVar2 < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return lVar2;
}

