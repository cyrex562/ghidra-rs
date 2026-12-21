
IMAGE_SECTION_HEADER * __cdecl FUN_10035cb0(int param_1)

{
  int iVar1;
  IMAGE_SECTION_HEADER *pIVar2;
  
  iVar1 = 7;
  pIVar2 = &IMAGE_SECTION_HEADER_10000170;
  while ((param_1 + 0xf0000000U < (uint)pIVar2->VirtualAddress ||
         (pIVar2->VirtualAddress + (pIVar2->Misc).PhysicalAddress <= param_1 + 0xf0000000U))) {
    pIVar2 = pIVar2 + 1;
    iVar1 = iVar1 + -1;
    if (iVar1 == 0) {
      return (IMAGE_SECTION_HEADER *)0x0;
    }
  }
  return pIVar2;
}

