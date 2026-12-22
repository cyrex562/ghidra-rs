
void __start(void)

{
  undefined8 in_v0;
  undefined8 uStack0000000000000000;
  undefined8 uStack0000000000000008;
  
  __libc_start_main(main,uStack0000000000000000,&uStack0000000000000008,__libc_csu_init,
                    __libc_csu_fini,in_v0,&uStack0000000000000000);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}

