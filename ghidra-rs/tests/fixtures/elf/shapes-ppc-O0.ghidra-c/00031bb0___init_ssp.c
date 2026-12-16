
void __init_ssp(void *entropy)

{
  int unaff__r2;
  
  if (entropy == (void *)0x0) {
    __stack_chk_guard = 0x65f3c384;
  }
  else {
    memcpyFast((____u8)&__stack_chk_guard,entropy,4);
  }
  *(uintptr_t *)(unaff__r2 + -0x7008) = __stack_chk_guard;
  return;
}

