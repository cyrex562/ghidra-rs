
/* DWARF original prototype: size_type
   max_size(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this) */

size_type __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::max_size
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this)

{
  ulong *puVar1;
  long in_FS_OFFSET;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  size_t __diffmax;
  size_t __allocmax;
  allocator_type *local_28;
  allocator_type *local_20;
  allocator_type *local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  __diffmax = 0x7fffffffffffffff;
  local_28 = _M_get_allocator(this);
  __allocmax = 0x7fffffffffffffff;
  local_20 = local_28;
  local_18 = local_28;
  puVar1 = min<long_unsigned_int>(&__diffmax,&__allocmax);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return *puVar1 - 1;
}

