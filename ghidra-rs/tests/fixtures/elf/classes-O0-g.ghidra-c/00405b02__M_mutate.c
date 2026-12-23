
/* DWARF original prototype: void
   _M_mutate(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this, size_type
   __pos, size_type __len1, char * __s, size_type __len2) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_M_mutate
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,size_type __pos,
          size_type __len1,char *__s,size_type __len2)

{
  size_type sVar1;
  pointer pcVar2;
  long in_FS_OFFSET;
  size_type __len2_local;
  char *__s_local;
  size_type __len1_local;
  size_type __pos_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  size_type __new_capacity;
  size_type __how_much;
  pointer __r;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  sVar1 = length(this);
  __how_much = (sVar1 - __pos) - __len1;
  sVar1 = length(this);
  __new_capacity = (sVar1 + __len2) - __len1;
  sVar1 = capacity(this);
  __r = _M_create(this,&__new_capacity,sVar1);
  if (__pos != 0) {
    pcVar2 = _M_data(this);
    _S_copy(__r,pcVar2,__pos);
  }
  if ((__s != (char *)0x0) && (__len2 != 0)) {
    _S_copy(__r + __pos,__s,__len2);
  }
  if (__how_much != 0) {
    pcVar2 = _M_data(this);
    _S_copy(__r + __pos + __len2,pcVar2 + __len1 + __pos,__how_much);
  }
  _M_dispose(this);
  _M_data(this,__r);
  _M_capacity(this,__new_capacity);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

