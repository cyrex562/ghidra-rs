
/* WARNING: Enum "SectionFlags": Some values do not have unique names */

int _IsNonwritableInCurrentImage(uchar *param_1)

{
  int iVar1;
  SectionFlags *pSVar2;
  
  iVar1 = 7;
  pSVar2 = &IMAGE_SECTION_HEADER_140000180.Characteristics;
  while ((param_1 + -0x140000000 < (uchar *)(ulonglong)pSVar2[-6] ||
         ((uchar *)(ulonglong)(((Misc *)(pSVar2 + -7))->PhysicalAddress + pSVar2[-6]) <=
          param_1 + -0x140000000))) {
    iVar1 = iVar1 + -1;
    pSVar2 = pSVar2 + 10;
    if (iVar1 == 0) {
      return 0;
    }
  }
  return ~*pSVar2 >> 0x1f;
}

