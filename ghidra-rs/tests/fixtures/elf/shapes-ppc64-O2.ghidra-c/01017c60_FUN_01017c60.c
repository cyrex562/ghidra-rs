
ulong FUN_01017c60(size_t param_1)

{
  int *piVar1;
  size_t sVar2;
  size_t *psVar3;
  
  if (param_1 == 0x17) {
    return (ulong)(byte)__libc.secure;
  }
  sVar2 = *__libc.auxv;
  if (sVar2 != 0) {
    psVar3 = __libc.auxv;
    do {
      if (sVar2 == param_1) {
        return psVar3[1];
      }
      sVar2 = psVar3[2];
      psVar3 = psVar3 + 2;
    } while (sVar2 != 0);
  }
  piVar1 = __errno_location();
  *piVar1 = 2;
  return 0;
}

