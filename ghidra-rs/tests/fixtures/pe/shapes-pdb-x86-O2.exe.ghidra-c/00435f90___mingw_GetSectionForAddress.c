
_IMAGE_SECTION_HEADER * __cdecl __mingw_GetSectionForAddress(void *param_1)

{
  int iVar1;
  IMAGE_SECTION_HEADER *pIVar2;
  
  iVar1 = 7;
  pIVar2 = &IMAGE_SECTION_HEADER_00400170;
  while (((int)param_1 - 0x400000U < ((_IMAGE_SECTION_HEADER *)pIVar2)->VirtualAddress ||
         (((_IMAGE_SECTION_HEADER *)pIVar2)->VirtualAddress +
          ((Misc *)&((_IMAGE_SECTION_HEADER *)pIVar2)->Misc)->PhysicalAddress <=
          (int)param_1 - 0x400000U))) {
    pIVar2 = pIVar2 + 1;
    iVar1 = iVar1 + -1;
    if (iVar1 == 0) {
      return (_IMAGE_SECTION_HEADER *)0x0;
    }
  }
  return (_IMAGE_SECTION_HEADER *)pIVar2;
}

