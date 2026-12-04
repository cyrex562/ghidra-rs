
/* void std::__detail::__to_chars_10_impl<unsigned int>(char*, unsigned int, unsigned int) */

void std::__detail::__to_chars_10_impl<unsigned_int>(char *param_1,uint param_2,uint param_3)

{
  uint uVar1;
  long in_FS_OFFSET;
  uint local_108;
  uint local_f4;
  char local_e8 [216];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  builtin_strncpy(local_e8,
                  "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
                  ,0xc9);
  local_f4 = param_2 - 1;
  local_108 = param_3;
  while (99 < local_108) {
    uVar1 = (local_108 % 100) * 2;
    local_108 = local_108 / 100;
    param_1[local_f4] = local_e8[uVar1 + 1];
    param_1[local_f4 - 1] = local_e8[uVar1];
    local_f4 = local_f4 - 2;
  }
  if (local_108 < 10) {
    *param_1 = (char)local_108 + '0';
  }
  else {
    param_1[1] = local_e8[local_108 * 2 + 1];
    *param_1 = local_e8[local_108 * 2];
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

