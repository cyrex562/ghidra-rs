
bool __thiscall
`anonymous_namespace'::itanium_demangle::
AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
::consumeIf(AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
            *this,basic_string_view<char,std::__1::char_traits<char>_> *param_1)

{
  uchar *puVar1;
  ulonglong uVar2;
  int iVar3;
  
  puVar1 = (uchar *)this->First;
  uVar2 = param_1->__size_;
  if (((ulonglong)((longlong)this->Last - (longlong)puVar1) < uVar2) ||
     (iVar3 = memcmp(puVar1,(uchar *)param_1->__data_,uVar2), iVar3 != 0)) {
    return false;
  }
  this->First = (char *)(puVar1 + uVar2);
  return true;
}

