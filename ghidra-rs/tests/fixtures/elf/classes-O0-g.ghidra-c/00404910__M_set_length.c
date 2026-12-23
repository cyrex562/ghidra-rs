
/* DWARF original prototype: void
   _M_set_length(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this, size_type
   __n) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_M_set_length
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,size_type __n)

{
  pointer pcVar1;
  long in_FS_OFFSET;
  size_type __n_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  char_type local_11;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  _M_length(this,__n);
  local_11 = '\0';
  pcVar1 = _M_data(this);
  char_traits<char>::assign(pcVar1 + __n,&local_11);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

