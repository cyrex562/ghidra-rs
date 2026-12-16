
unsigned_long __getauxval(unsigned_long item)

{
  uint uVar1;
  int *piVar2;
  size_t sVar3;
  size_t *psVar4;
  
                    /* Unresolved local var: size_t * auxv@[???] */
  if (item == 0x17) {
    uVar1 = (uint)(byte)__libc.secure;
  }
  else {
    sVar3 = *__libc.auxv;
    if (sVar3 != 0) {
      psVar4 = __libc.auxv;
      do {
        if (sVar3 == item) {
          return psVar4[1];
        }
        sVar3 = psVar4[2];
        psVar4 = psVar4 + 2;
      } while (sVar3 != 0);
    }
    piVar2 = __errno_location();
    *piVar2 = 2;
    uVar1 = 0;
  }
  return uVar1;
}

