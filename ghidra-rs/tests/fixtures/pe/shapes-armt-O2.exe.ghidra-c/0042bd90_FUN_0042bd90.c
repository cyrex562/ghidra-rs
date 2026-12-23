
/* WARNING: Enum "SectionFlags": Some values do not have unique names */

uint FUN_0042bd90(int param_1)

{
  int iVar1;
  SectionFlags *pSVar2;
  
  iVar1 = 7;
  pSVar2 = &IMAGE_SECTION_HEADER_00400170.Characteristics;
  while ((param_1 - 0x400000U < pSVar2[-6] ||
         (((Misc *)(pSVar2 + -7))->PhysicalAddress + pSVar2[-6] <= param_1 - 0x400000U))) {
    pSVar2 = pSVar2 + 10;
    iVar1 = iVar1 + -1;
    if (iVar1 == 0) {
      return 0;
    }
  }
  return ~*pSVar2 >> 0x1f;
}

