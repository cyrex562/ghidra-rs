
/* WARNING: Function: __sparc_get_pc_thunk.l7 replaced with injection: sparc_get_pc_thunk.l7 */
/* WARNING: Removing unreachable block (ram,0x0043d044) */
/* WARNING: Removing unreachable block (ram,0x0043d004) */

void _start(void)

{
  code *pcVar1;
  undefined8 uStackX_87f;
  undefined1 auStackX_887 [540];
  
  __libc_start_main(main,uStackX_87f,auStackX_887,__libc_csu_init,__libc_csu_fini);
                    /* WARNING: Does not return */
  pcVar1 = (code *)IllegalInstructionTrap(0);
  (*pcVar1)();
}

