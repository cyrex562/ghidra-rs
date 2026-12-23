
/* WARNING: Enum "SectionFlags": Some values do not have unique names */

_IMAGE_SECTION_HEADER * _FindPESectionExec(ulong64 param_1)

{
  IMAGE_SECTION_HEADER *pIVar1;
  int iVar2;
  
  iVar2 = 7;
  pIVar1 = &IMAGE_SECTION_HEADER_140000180;
  do {
    if ((*(byte *)((longlong)&((_IMAGE_SECTION_HEADER *)pIVar1)->Characteristics + 3) >> 5 & 1) != 0
       ) {
      if (param_1 == 0) {
        return (_IMAGE_SECTION_HEADER *)pIVar1;
      }
      param_1 = param_1 - 1;
    }
    iVar2 = iVar2 + -1;
    pIVar1 = pIVar1 + 1;
  } while (iVar2 != 0);
  return (_IMAGE_SECTION_HEADER *)0x0;
}

