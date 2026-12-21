
/* (anonymous namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::consumeIf(std::basic_string_view<char, std::char_traits<char> >)
    */

undefined8
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::consumeIf(long *param_1,void *param_2,size_t param_3)

{
  void *pvVar1;
  int iVar2;
  undefined8 uVar3;
  
  pvVar1 = (void *)*param_1;
  if (((ulong)(param_1[1] - (long)pvVar1) < param_3) ||
     (iVar2 = _memcmp(pvVar1,param_2,param_3), iVar2 != 0)) {
    uVar3 = 0;
  }
  else {
    *param_1 = (long)pvVar1 + param_3;
    uVar3 = 1;
  }
  return uVar3;
}

