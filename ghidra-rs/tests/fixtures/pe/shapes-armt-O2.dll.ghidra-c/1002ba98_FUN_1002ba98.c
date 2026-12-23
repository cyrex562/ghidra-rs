
IMAGE_SECTION_HEADER * FUN_1002ba98(int param_1)

{
  IMAGE_SECTION_HEADER *pIVar1;
  int iVar2;
  
  iVar2 = 7;
  pIVar1 = &IMAGE_SECTION_HEADER_10000170;
  while ((param_1 + 0xf0000000U < (uint)pIVar1->VirtualAddress ||
         ((pIVar1->Misc).PhysicalAddress + pIVar1->VirtualAddress <= param_1 + 0xf0000000U))) {
    pIVar1 = pIVar1 + 1;
    iVar2 = iVar2 + -1;
    if (iVar2 == 0) {
      return (IMAGE_SECTION_HEADER *)0x0;
    }
  }
  return pIVar1;
}

