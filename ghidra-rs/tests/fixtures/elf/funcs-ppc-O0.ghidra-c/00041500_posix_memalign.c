
c_int posix_memalign(____align_8__u8 *result,usize alloc_alignment,usize n)

{
  ulonglong uVar1;
  c_int cVar2;
  ____u8 puVar3;
  ____align_8__u8 puVar4;
  uint uVar5;
  
  cVar2 = 0x16;
  if (3 < alloc_alignment) {
                    /* Unresolved local var: u32 size@[???]
                       Unresolved local var: mem.Alignment max_align@[???]
                       Unresolved local var: usize max_align_bytes@[???]
                       Unresolved local var: u8 * ptr@[???]
                       Unresolved local var: u8 * base@[???] */
    uVar1 = 0x20U - LZCOUNT(alloc_alignment - 1 & ~alloc_alignment) & 0x1f;
    uVar5 = (uint)uVar1;
    if (uVar1 < 4) {
      uVar5 = 3;
    }
    puVar3 = alloc((1 << uVar5) + n,(mem_Alignment)uVar5);
    if (puVar3 == (____u8)0x0) {
      cVar2 = 0xc;
    }
    else {
      puVar4 = puVar3 + (1 << uVar5);
                    /* Unresolved local var: c.malloc.Header * header@[DW_OP_breg3(r3): 0;
                       DW_OP_plus_uconst: 4294967288; DW_OP_stack_value] */
      *(usize *)(puVar4 + -4) = n << 5 | uVar5;
      *(usize *)(puVar4 + -8) = n >> 0x1b;
      *result = puVar4;
      cVar2 = 0;
    }
  }
  return cVar2;
}

