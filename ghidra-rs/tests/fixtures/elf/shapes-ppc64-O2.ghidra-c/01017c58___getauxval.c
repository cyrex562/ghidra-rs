
unsigned_long __getauxval(unsigned_long item)

{
  int *piVar1;
  unsigned_long *puVar2;
  unsigned_long uVar3;
  long in_r12;
  
                    /* Unresolved local var: size_t * auxv@[???] */
  if (item == 0x17) {
    return (ulong)*(byte *)(in_r12 + 0x20fd2);
  }
  puVar2 = *(unsigned_long **)(in_r12 + 0x20fd8);
  uVar3 = *puVar2;
  if (uVar3 != 0) {
    do {
      if (uVar3 == item) {
        return puVar2[1];
      }
      uVar3 = puVar2[2];
      puVar2 = puVar2 + 2;
    } while (uVar3 != 0);
  }
  piVar1 = __errno_location();
  *piVar1 = 2;
  return 0;
}

