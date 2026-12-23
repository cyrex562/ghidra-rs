
size_type std::vector<int,_std::allocator<int>_>::_S_max_size(_Tp_alloc_type *__a)

{
  ulong *puVar1;
  long in_FS_OFFSET;
  _Tp_alloc_type *__a_local;
  size_t __diffmax;
  size_t __allocmax;
  _Tp_alloc_type *local_28;
  _Tp_alloc_type *local_20;
  _Tp_alloc_type *local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  __diffmax = 0x1fffffffffffffff;
  __allocmax = 0x1fffffffffffffff;
  local_28 = __a;
  local_20 = __a;
  local_18 = __a;
  puVar1 = min<long_unsigned_int>(&__diffmax,&__allocmax);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return *puVar1;
}

