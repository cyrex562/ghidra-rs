
____align_8__u8 _malloc(usize n)

{
  ulong *puVar1;
  int *piVar2;
  
                    /* local function entry for global function malloc at {@address 01016f90} */
                    /* Unresolved local var: bool is_comptime@[???] */
  if ((n >> 0x3a == 0) &&
     (puVar1 = (ulong *)_heap_SmpAllocator_alloc(n + 8,8), puVar1 != (ulong *)0x0)) {
                    /* Unresolved local var: c.malloc.Header * header@[???] */
    *puVar1 = n << 6 | 3;
    return (____align_8__u8)(puVar1 + 1);
  }
  piVar2 = __errno_location();
  *piVar2 = 0xc;
  return (____align_8__u8)0x0;
}

