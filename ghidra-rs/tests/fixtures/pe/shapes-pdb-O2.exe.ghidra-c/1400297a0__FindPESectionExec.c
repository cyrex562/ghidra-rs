
/* WARNING: Enum "SectionFlags": Some values do not have unique names */

_IMAGE_SECTION_HEADER * __cdecl _FindPESectionExec(ulong64 param_1)

{
  IMAGE_SECTION_HEADER *pIVar1;
  int iVar2;
  
  iVar2 = 7;
  pIVar1 = &IMAGE_SECTION_HEADER_140000180;
  do {
    if ((((_IMAGE_SECTION_HEADER *)pIVar1)->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
      if (param_1 == 0) {
        return (_IMAGE_SECTION_HEADER *)pIVar1;
      }
      param_1 = param_1 - 1;
    }
    pIVar1 = pIVar1 + 1;
    iVar2 = iVar2 + -1;
  } while (iVar2 != 0);
  return (_IMAGE_SECTION_HEADER *)0x0;
}

