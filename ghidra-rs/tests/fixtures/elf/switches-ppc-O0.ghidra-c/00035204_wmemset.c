
i32 * wmemset(i32 *dest,i32 elem,usize len)

{
  i32 *piVar1;
  longlong lVar2;
  
  if (len != 0) {
    piVar1 = dest + -1;
    lVar2 = ((((ulonglong)len & 0x3fffffff) * 4 - 4 & 0xffffffff) >> 2) + 1;
    do {
      piVar1 = piVar1 + 1;
      *piVar1 = elem;
      lVar2 = lVar2 + -1;
    } while (lVar2 != 0);
  }
  return dest;
}

