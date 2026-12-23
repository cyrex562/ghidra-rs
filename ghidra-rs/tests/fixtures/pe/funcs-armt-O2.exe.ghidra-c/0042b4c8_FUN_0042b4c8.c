
IMAGE_SECTION_HEADER * FUN_0042b4c8(int param_1)

{
  IMAGE_SECTION_HEADER *pIVar1;
  int iVar2;
  
  iVar2 = 7;
  pIVar1 = &IMAGE_SECTION_HEADER_00400170;
  while ((param_1 - 0x400000U < (uint)pIVar1->VirtualAddress ||
         ((pIVar1->Misc).PhysicalAddress + pIVar1->VirtualAddress <= param_1 - 0x400000U))) {
    pIVar1 = pIVar1 + 1;
    iVar2 = iVar2 + -1;
    if (iVar2 == 0) {
      return (IMAGE_SECTION_HEADER *)0x0;
    }
  }
  return pIVar1;
}

