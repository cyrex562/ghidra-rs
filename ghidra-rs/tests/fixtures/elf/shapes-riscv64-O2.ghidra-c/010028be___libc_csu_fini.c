
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __libc_csu_fini(void)

{
  gp = &__global_pointer_;
  return;
}

