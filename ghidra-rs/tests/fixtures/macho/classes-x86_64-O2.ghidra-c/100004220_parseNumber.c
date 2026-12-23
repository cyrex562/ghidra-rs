
/* (anonymous namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::parseNumber(bool) */

undefined1  [16] __thiscall
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::parseNumber(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
              *this,bool param_1)

{
  char *pcVar1;
  char *pcVar2;
  undefined *puVar3;
  char *pcVar4;
  long lVar5;
  char *pcVar6;
  undefined1 auVar7 [16];
  
  pcVar1 = *(char **)this;
  pcVar2 = *(char **)(this + 8);
  pcVar6 = pcVar1;
  if ((pcVar1 != pcVar2 && param_1) && (*pcVar1 == 'n')) {
    pcVar6 = pcVar1 + 1;
    *(char **)this = pcVar6;
  }
  puVar3 = PTR___DefaultRuneLocale_100022038;
  if ((pcVar2 == pcVar6) || ((long)*pcVar6 < 0)) {
    return ZEXT816(0);
  }
  lVar5 = 0;
  pcVar4 = (char *)0x0;
  if ((PTR___DefaultRuneLocale_100022038[(long)*pcVar6 * 4 + 0x3d] & 4) != 0) {
    do {
      if (((long)*pcVar6 < 0) || ((puVar3[(long)*pcVar6 * 4 + 0x3d] & 4) == 0)) goto LAB_10000428f;
      pcVar6 = pcVar6 + 1;
      *(char **)this = pcVar6;
    } while (pcVar6 != pcVar2);
    pcVar6 = pcVar2;
LAB_10000428f:
    lVar5 = (long)pcVar6 - (long)pcVar1;
    pcVar4 = pcVar1;
  }
  auVar7._8_8_ = lVar5;
  auVar7._0_8_ = pcVar4;
  return auVar7;
}

