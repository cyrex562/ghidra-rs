
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __stdio_exit(void)

{
  long *plVar1;
  long in_r12;
  long lVar2;
  
                    /* Unresolved local var: FILE * f@[???] */
  plVar1 = (long *)FUN_010150f4();
  for (lVar2 = *plVar1; lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x70)) {
    FUN_0101502c(lVar2);
  }
  FUN_0101502c(*(undefined8 *)(in_r12 + 0x21644));
  FUN_0101502c(*(undefined8 *)(in_r12 + 0x21014));
  FUN_0101502c(*(undefined8 *)(in_r12 + 0x21644));
  return;
}

