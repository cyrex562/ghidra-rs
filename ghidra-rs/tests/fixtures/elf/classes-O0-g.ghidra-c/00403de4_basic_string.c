
/* DWARF original prototype: void
   basic_string(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::basic_string
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this)

{
  pointer __dat;
  long in_FS_OFFSET;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  allocator<char> local_31;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *local_30;
  allocator<char> *local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_28 = &local_31;
  __dat = _M_local_data(this);
  _Alloc_hider::_Alloc_hider(&this->_M_dataplus,__dat,&local_31);
  __new_allocator<char>::~__new_allocator(&local_31.super___new_allocator<char>);
  local_30 = this;
  _M_set_length(this,0);
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

