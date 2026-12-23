
/* WARNING: Enum "SectionFlags": Some values do not have unique names */

_IMAGE_SECTION_HEADER * __cdecl _FindPESectionExec(uint param_1)

{
  int iVar1;
  IMAGE_SECTION_HEADER *pIVar2;
  
  iVar1 = 7;
  pIVar2 = &IMAGE_SECTION_HEADER_00400170;
  do {
    if ((((_IMAGE_SECTION_HEADER *)pIVar2)->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
      if (param_1 == 0) {
        return (_IMAGE_SECTION_HEADER *)pIVar2;
      }
      param_1 = param_1 - 1;
    }
    pIVar2 = pIVar2 + 1;
    iVar1 = iVar1 + -1;
  } while (iVar1 != 0);
  return (_IMAGE_SECTION_HEADER *)0x0;
}

