
void processEntry _start(undefined4 param_1,undefined4 param_2,undefined1 param_3)

{
  __libc_start_main(*(undefined4 *)((int)&DAT_00027bbc + DAT_00027bc0 + DAT_00027bbc),param_2,
                    &param_3,0,0,param_1);
                    /* WARNING: Subroutine does not return */
  abort();
}

