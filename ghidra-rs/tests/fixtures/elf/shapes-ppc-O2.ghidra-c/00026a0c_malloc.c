
____align_8__u8 malloc(usize n)

{
  uint *puVar1;
  int *piVar2;
  uint *puVar3;
  
                    /* Unresolved local var: u32 size@[???]
                       Unresolved local var: u8 * ptr@[???]
                       Unresolved local var: u8 * base@[???] */
  puVar1 = (uint *)alloc(n + 8,8);
  if (puVar1 == (uint *)0x0) {
    piVar2 = __errno_location();
    *piVar2 = 0xc;
    puVar3 = (uint *)0x0;
  }
  else {
                    /* Unresolved local var: c.malloc.Header * header@[???] */
    puVar3 = puVar1 + 2;
    *puVar1 = n >> 0x1b;
    puVar1[1] = n << 5 | 3;
  }
  return (____align_8__u8)puVar3;
}

