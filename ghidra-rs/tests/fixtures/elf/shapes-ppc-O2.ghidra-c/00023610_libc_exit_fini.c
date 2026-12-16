
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void libc_exit_fini(void)

{
  Elf32_Ehdr *pEVar1;
  
                    /* Unresolved local var: uintptr_t a@[???] */
  pEVar1 = &__init_array_end;
  while (&__init_array_end < pEVar1) {
    pEVar1 = (Elf32_Ehdr *)&pEVar1[-1].e_shnum;
    (**(code **)pEVar1)();
  }
  dummy();
  return;
}

