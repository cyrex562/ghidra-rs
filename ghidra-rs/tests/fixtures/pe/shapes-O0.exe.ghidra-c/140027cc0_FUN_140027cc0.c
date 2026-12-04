
longlong FUN_140027cc0(longlong param_1)

{
  code *pcVar1;
  
  if (SBORROW8(0,param_1)) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return -param_1;
}

