
long64 __cdecl __addvdi3(long64 param_1,long64 param_2)

{
  ulonglong uVar1;
  code *pcVar2;
  
  uVar1 = param_2 + param_1;
  if ((longlong)((param_1 ^ uVar1) & (param_2 ^ uVar1)) < 0) {
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar1;
}

