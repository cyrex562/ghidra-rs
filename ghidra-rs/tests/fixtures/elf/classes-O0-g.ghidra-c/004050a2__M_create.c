
/* DWARF original prototype: pointer
   _M_create(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this, size_type *
   __capacity, size_type __old_capacity) */

pointer __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_M_create
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,
          size_type *__capacity,size_type __old_capacity)

{
  ulong uVar1;
  size_type sVar2;
  allocator_type *__a;
  pointer pcVar3;
  size_type __old_capacity_local;
  size_type *__capacity_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  
  uVar1 = *__capacity;
  sVar2 = max_size(this);
  if (sVar2 < uVar1) {
    std::__throw_length_error("basic_string::_M_create");
  }
  if ((__old_capacity < *__capacity) && (*__capacity < __old_capacity * 2)) {
    *__capacity = __old_capacity * 2;
    uVar1 = *__capacity;
    sVar2 = max_size(this);
    if (sVar2 < uVar1) {
      sVar2 = max_size(this);
      *__capacity = sVar2;
    }
  }
  sVar2 = *__capacity;
  __a = _M_get_allocator(this);
  pcVar3 = _S_allocate(__a,sVar2 + 1);
  return pcVar3;
}

