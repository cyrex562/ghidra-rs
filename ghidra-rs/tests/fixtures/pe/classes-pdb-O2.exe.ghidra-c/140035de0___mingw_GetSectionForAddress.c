
_IMAGE_SECTION_HEADER * __cdecl __mingw_GetSectionForAddress(void *param_1)

{
  IMAGE_SECTION_HEADER *pIVar1;
  int iVar2;
  
  iVar2 = 7;
  pIVar1 = &IMAGE_SECTION_HEADER_140000180;
  while (((longlong)param_1 - 0x140000000U <
          (ulonglong)((_IMAGE_SECTION_HEADER *)pIVar1)->VirtualAddress ||
         ((ulonglong)
          (((_IMAGE_SECTION_HEADER *)pIVar1)->VirtualAddress +
          (((_IMAGE_SECTION_HEADER *)pIVar1)->Misc).PhysicalAddress) <=
          (longlong)param_1 - 0x140000000U))) {
    pIVar1 = pIVar1 + 1;
    iVar2 = iVar2 + -1;
    if (iVar2 == 0) {
      return (_IMAGE_SECTION_HEADER *)0x0;
    }
  }
  return (_IMAGE_SECTION_HEADER *)pIVar1;
}

