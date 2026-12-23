
____align_8__u8 aligned_alloc(usize alloc_alignment,usize n)

{
  ulonglong uVar1;
  ____u8 puVar2;
  int *piVar3;
  uint uVar4;
  
                    /* Unresolved local var: u32 size@[???]
                       Unresolved local var: mem.Alignment max_align@[???]
                       Unresolved local var: usize max_align_bytes@[???]
                       Unresolved local var: u8 * ptr@[???]
                       Unresolved local var: u8 * base@[???] */
  uVar1 = 0x20U - LZCOUNT(alloc_alignment - 1 & ~alloc_alignment) & 0x1f;
  uVar4 = (uint)uVar1;
  if (uVar1 < 4) {
    uVar4 = 3;
  }
  puVar2 = alloc((1 << uVar4) + n,(mem_Alignment)uVar4);
  if (puVar2 == (____u8)0x0) {
    piVar3 = __errno_location();
    *piVar3 = 0xc;
    puVar2 = (____u8)0x0;
  }
  else {
    puVar2 = puVar2 + (1 << uVar4);
                    /* Unresolved local var: c.malloc.Header * header@[DW_OP_breg3(r3): 0;
                       DW_OP_plus_uconst: 4294967288; DW_OP_stack_value] */
    *(usize *)(puVar2 + -4) = n << 5 | uVar4;
    *(usize *)(puVar2 + -8) = n >> 0x1b;
  }
  return puVar2;
}

