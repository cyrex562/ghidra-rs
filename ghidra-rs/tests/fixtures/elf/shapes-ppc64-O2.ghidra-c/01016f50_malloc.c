
____align_8__u8 malloc(usize n)

{
  ulong *puVar1;
  int *piVar2;
  
                    /* Unresolved local var: u58 size@[???]
                       Unresolved local var: u8 * ptr@[???]
                       Unresolved local var: u8 * base@[???] */
  if ((n >> 0x3a == 0) && (puVar1 = (ulong *)FUN_01017268(n + 8,3), puVar1 != (ulong *)0x0)) {
    *puVar1 = n << 6 | 3;
    return (____align_8__u8)(puVar1 + 1);
  }
  piVar2 = __errno_location();
  *piVar2 = 0xc;
  return (____align_8__u8)0x0;
}

