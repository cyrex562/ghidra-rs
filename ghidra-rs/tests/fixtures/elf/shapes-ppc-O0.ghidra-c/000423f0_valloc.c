
____align_8__u8 valloc(usize n)

{
  ulonglong uVar1;
  uint uVar2;
  ____u8 puVar3;
  int *piVar4;
  
                    /* Unresolved local var: usize size@[???] */
  if (cached_result.raw == 0) {
    uVar2 = sysconf(0x1e);
    cached_result.raw = 0x40000;
    if (0 < (int)uVar2) {
      cached_result.raw = uVar2 & ~((int)uVar2 >> 0x1f);
    }
  }
                    /* Unresolved local var: u32 size@[DW_OP_reg30(r30)]
                       Unresolved local var: mem.Alignment max_align@[???]
                       Unresolved local var: usize max_align_bytes@[???]
                       Unresolved local var: u8 * ptr@[???]
                       Unresolved local var: u8 * base@[???] */
  uVar1 = 0x20U - LZCOUNT(cached_result.raw - 1 & ~cached_result.raw) & 0x1f;
  uVar2 = (uint)uVar1;
  if (uVar1 < 4) {
    uVar2 = 3;
  }
  puVar3 = alloc((1 << uVar2) + n,(mem_Alignment)uVar2);
  if (puVar3 == (____u8)0x0) {
    piVar4 = __errno_location();
    *piVar4 = 0xc;
    puVar3 = (____u8)0x0;
  }
  else {
    puVar3 = puVar3 + (1 << uVar2);
                    /* Unresolved local var: c.malloc.Header * header@[DW_OP_breg3(r3): 0;
                       DW_OP_plus_uconst: 4294967288; DW_OP_stack_value] */
    *(usize *)(puVar3 + -4) = n << 5 | uVar2;
    *(usize *)(puVar3 + -8) = n >> 0x1b;
  }
  return puVar3;
}

