
/* DWARF original name: __resize_and_overwrite<std::__cxx11::to_string(int)::<lambda(char*,
   std::size_t)> >
   DWARF original prototype: void
   __resize_and_overwrite<std::__cxx11::to_string(int)::<lambda(char*,_std::size_t)>_>(basic_string<char,_std::char_traits<char>,_std::allocator<char>_>
   * this, size_type __n, type __op) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::
__resize_and_overwrite<std::__cxx11::to_string(int)::<lambda(char*,_std::size_t)>_>
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,size_type __n,
          type __op)

{
  long lVar1;
  pointer __p_00;
  ulong uVar2;
  long in_FS_OFFSET;
  type __op_local;
  size_type __n_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  char *__p;
  ulong __r;
  _Terminator __term;
  
  __op_local.____uval = __op.____uval;
  __op_local._0_8_ = __op._0_8_;
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  reserve(this,__n);
  __p_00 = _M_data(this);
  __term._M_r = 0;
  __term._M_this = this;
  uVar2 = remove_reference<std::__cxx11::to_string(int)::<lambda(char*,_std::size_t)>&>::type::
          operator()(&__op_local,__p_00,__n);
  __term._M_r = uVar2;
  __resize_and_overwrite<std::__cxx11::to_string(int)::<lambda(char*,_std::size_t)>_>::_Terminator::
  ~_Terminator(&__term);
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

