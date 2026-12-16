
____align_8__u8 reallocarray(____align_8__u8 opt_base,usize elems,usize len)

{
  int *piVar1;
  ____align_8__u8 puVar2;
  
                    /* Unresolved local var: usize n@[???] */
  if ((ulonglong)elems * (ulonglong)len >> 0x20 == 0) {
    puVar2 = realloc(opt_base,elems * len);
  }
  else {
    piVar1 = __errno_location();
    *piVar1 = 0xc;
    puVar2 = (____align_8__u8)0x0;
  }
  return puVar2;
}

