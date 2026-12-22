
/* WARNING: Control flow encountered bad instruction data */

void _start(void)

{
  long in_r12;
  undefined1 uStack0000000000000000;
  
  FUN_01011dd8(&uStack0000000000000000,(ulong)*(uint *)(in_r12 + 0x2c) + in_r12);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}

