
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __stdio_exit(void)

{
  long *plVar1;
  long in_r12;
  long lVar2;
  
                    /* Unresolved local var: FILE * f@[???] */
  plVar1 = (long *)FUN_01014cd4();
  for (lVar2 = *plVar1; lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x70)) {
    FUN_01014c0c(lVar2);
  }
  FUN_01014c0c(*(undefined8 *)(in_r12 + 0x21564));
  FUN_01014c0c(*(undefined8 *)(in_r12 + 0x20f34));
  FUN_01014c0c(*(undefined8 *)(in_r12 + 0x21564));
  return;
}

