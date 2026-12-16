
__anyopaque
bsearch(anyopaque *key,anyopaque *base,usize n,usize size,
       _func_c_int_anyopaque_ptr_anyopaque_ptr *compare)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
                    /* Unresolved local var: usize low@[???]
                       Unresolved local var: u8 * base_bytes@[???]
                       Unresolved local var: usize high@[???] */
  if (n != 0) {
    uVar3 = (ulonglong)n;
    uVar5 = 0;
    do {
      uVar4 = ((uVar3 - uVar5 & 0xffffffff) >> 1) + uVar5;
      uVar1 = (*compare)(key,base + (int)uVar4 * size);
      uVar2 = 2;
      if (uVar1 != 0) {
        uVar2 = uVar1 >> 0x1f;
      }
      if (uVar2 == 0) {
                    /* Unresolved local var: u8 * elem@[???]
                       Unresolved local var: usize mid@[???] */
        uVar5 = uVar4 + 1;
      }
      else {
        uVar3 = uVar4;
        if (uVar2 != 1) {
          return base + (int)uVar4 * size;
        }
      }
    } while ((uVar5 & 0xffffffff) < (uVar3 & 0xffffffff));
  }
  return (__anyopaque)0x0;
}

