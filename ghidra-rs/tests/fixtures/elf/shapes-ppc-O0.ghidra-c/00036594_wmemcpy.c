
i32 * wmemcpy(i32 *dest,i32 *src,usize len)

{
  undefined1 *puVar1;
  undefined1 *puVar2;
  longlong lVar3;
  
  lVar3 = ((ulonglong)len & 0x3fffffff) << 2;
  if ((len & 0x3fffffff) != 0) {
    puVar1 = (undefined1 *)((int)src + -1);
    puVar2 = (undefined1 *)((int)dest + -1);
    do {
      puVar1 = puVar1 + 1;
      puVar2 = puVar2 + 1;
      *puVar2 = *puVar1;
      lVar3 = lVar3 + -1;
    } while (lVar3 != 0);
  }
  return dest;
}

