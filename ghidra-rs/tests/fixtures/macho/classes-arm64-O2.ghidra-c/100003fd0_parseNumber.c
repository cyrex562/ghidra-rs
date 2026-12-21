
/* (anonymous namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::parseNumber(bool) */

undefined1  [16] __thiscall
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::parseNumber(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
              *this,bool param_1)

{
  undefined *puVar1;
  char *pcVar2;
  char *pcVar3;
  undefined1 auVar4 [16];
  
  auVar4._0_8_ = *(char **)this;
  pcVar3 = *(char **)(this + 8);
  pcVar2 = auVar4._0_8_;
  if (((param_1) && (auVar4._0_8_ != pcVar3)) && (*auVar4._0_8_ == 'n')) {
    pcVar2 = auVar4._0_8_ + 1;
    *(char **)this = pcVar2;
  }
  puVar1 = PTR___DefaultRuneLocale_100028098;
  if (((pcVar3 == pcVar2) || ((long)*pcVar2 < 0)) ||
     ((*(uint *)(PTR___DefaultRuneLocale_100028098 + (long)*pcVar2 * 4 + 0x3c) >> 10 & 1) == 0)) {
    return ZEXT816(0);
  }
  do {
    if (((long)*pcVar2 < 0) || ((*(uint *)(puVar1 + (long)*pcVar2 * 4 + 0x3c) >> 10 & 1) == 0))
    goto LAB_100004058;
    pcVar2 = pcVar2 + 1;
    *(char **)this = pcVar2;
  } while (pcVar2 != pcVar3);
  pcVar2 = pcVar3;
LAB_100004058:
  auVar4._8_8_ = (long)pcVar2 - (long)auVar4._0_8_;
  return auVar4;
}

