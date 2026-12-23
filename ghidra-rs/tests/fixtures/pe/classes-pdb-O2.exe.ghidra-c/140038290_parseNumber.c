
basic_string_view<char,std::__1::char_traits<char>_> * __thiscall
`anonymous_namespace'::itanium_demangle::
AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
::parseNumber(AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
              *this,basic_string_view<char,std::__1::char_traits<char>_> *__return_storage_ptr__,
             bool param_1)

{
  char *pcVar1;
  char *pcVar2;
  char *pcVar3;
  
  pcVar1 = __return_storage_ptr__->__data_;
  pcVar2 = (char *)__return_storage_ptr__->__size_;
  pcVar3 = pcVar1;
  if ((pcVar1 != pcVar2 && param_1) && (*pcVar1 == 'n')) {
    pcVar3 = pcVar1 + 1;
    __return_storage_ptr__->__data_ = pcVar3;
  }
  if ((pcVar2 == pcVar3) || (9 < (int)*pcVar3 - 0x30U)) {
    this->First = (char *)0x0;
    this->Last = (char *)0x0;
    return (basic_string_view<char,std::__1::char_traits<char>_> *)this;
  }
  do {
    if (9 < (int)*pcVar3 - 0x30U) goto LAB_1400382fd;
    pcVar3 = pcVar3 + 1;
    __return_storage_ptr__->__data_ = pcVar3;
  } while (pcVar3 != pcVar2);
  pcVar3 = pcVar2;
LAB_1400382fd:
  this->First = pcVar1;
  this->Last = pcVar3 + -(longlong)pcVar1;
  return (basic_string_view<char,std::__1::char_traits<char>_> *)this;
}

