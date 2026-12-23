
/* DWARF original name: __to_chars_10_impl<unsigned int> */

void std::__detail::__to_chars_10_impl<unsigned_int>(char *__first,uint __len,uint __val)

{
  long lVar1;
  uint uVar2;
  long in_FS_OFFSET;
  uint __val_local;
  uint __len_local;
  char *__first_local;
  uint __pos;
  uint __num_1;
  uint __num;
  char __digits [201];
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  builtin_strncpy(__digits,
                  "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
                  ,0xc9);
  __pos = __len - 1;
  __val_local = __val;
  while (99 < __val_local) {
    uVar2 = (__val_local % 100) * 2;
    __val_local = __val_local / 100;
    __first[__pos] = __digits[uVar2 + 1];
    __first[__pos - 1] = __digits[uVar2];
    __pos = __pos - 2;
  }
  if (__val_local < 10) {
    *__first = (char)__val_local + '0';
  }
  else {
    __first[1] = __digits[__val_local * 2 + 1];
    *__first = __digits[__val_local * 2];
  }
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

