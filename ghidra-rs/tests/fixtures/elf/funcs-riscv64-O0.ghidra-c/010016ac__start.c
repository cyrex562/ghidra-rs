
void _start(void)

{
  undefined8 uVar1;
  undefined8 uStack0000000000000000;
  undefined1 uStack0000000000000008;
  
  uVar1 = _PREINIT_0();
  FUN_ram_010019a0(main,uStack0000000000000000,&uStack0000000000000008,__libc_csu_init,
                   __libc_csu_fini,uVar1,&uStack0000000000000000);
  ebreak();
  gp = &__global_pointer_;
  return;
}

