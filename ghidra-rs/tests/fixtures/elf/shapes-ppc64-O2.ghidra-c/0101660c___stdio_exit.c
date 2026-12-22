
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __stdio_exit(void)

{
  long *plVar1;
  long in_r12;
  long lVar2;
  
                    /* Unresolved local var: FILE * f@[???] */
  plVar1 = (long *)FUN_01016774();
  for (lVar2 = *plVar1; lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x70)) {
    FUN_010166ac(lVar2);
  }
  FUN_010166ac(*(undefined8 *)(in_r12 + 0x22a94));
  FUN_010166ac(*(undefined8 *)(in_r12 + 0x22444));
  FUN_010166ac(*(undefined8 *)(in_r12 + 0x22a94));
  return;
}

