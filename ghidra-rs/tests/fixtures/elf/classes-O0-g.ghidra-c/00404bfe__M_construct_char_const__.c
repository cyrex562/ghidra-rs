
/* DWARF original name: _M_construct<char const*>
   DWARF original prototype: void
   _M_construct<char_const*>(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *
   this, char * __beg, char * __end, forward_iterator_tag param_3) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::
_M_construct<char_const*>
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,char *__beg,
          char *__end,forward_iterator_tag param_3)

{
  long lVar1;
  pointer pcVar2;
  long in_FS_OFFSET;
  char *__end_local;
  char *__beg_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  size_type __dnew;
  _Guard __guard;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  __dnew = (long)__end - (long)__beg;
  __guard._M_guarded = (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *)__beg;
  if (0xf < __dnew) {
    pcVar2 = _M_create(this,&__dnew,0);
    _M_data(this,pcVar2);
    _M_capacity(this,__dnew);
  }
  string::_M_construct<char_const*>(char_const*,char_const*,std::forward_iterator_tag)::_Guard::
  _Guard(std::__cxx11::string__(&__guard,this);
  pcVar2 = _M_data(this);
  _S_copy_chars<char_const*>(pcVar2,__beg,__end);
  __guard._M_guarded = (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *)0x0;
  _M_set_length(this,__dnew);
  _M_construct<char_const*>::_Guard::~_Guard(&__guard);
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

