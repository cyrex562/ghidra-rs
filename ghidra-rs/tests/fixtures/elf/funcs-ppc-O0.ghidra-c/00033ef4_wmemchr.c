
__i32 wmemchr(i32 *ptr,i32 value,usize len)

{
  undefined4 in_register_00000028;
  int *piVar1;
  longlong lVar2;
  
  lVar2 = CONCAT44(in_register_00000028,len);
  if (len != 0) {
    piVar1 = ptr + -1;
    do {
      piVar1 = piVar1 + 1;
      if (*piVar1 == value) {
        return piVar1;
      }
      lVar2 = lVar2 + -1;
    } while (lVar2 != 0);
  }
  return (__i32)0x0;
}

