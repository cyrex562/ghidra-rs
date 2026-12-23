
/* WARNING: Enum "SectionFlags": Some values do not have unique names */

int __cdecl _IsNonwritableInCurrentImage(uchar *param_1)

{
  int iVar1;
  Misc *pMVar2;
  
  iVar1 = 7;
  pMVar2 = &IMAGE_SECTION_HEADER_00400170.Misc;
  while ((param_1 + -0x400000 < (uchar *)pMVar2[1].PhysicalAddress ||
         ((uchar *)pMVar2[1].PhysicalAddress + pMVar2->PhysicalAddress <= param_1 + -0x400000))) {
    pMVar2 = pMVar2 + 10;
    iVar1 = iVar1 + -1;
    if (iVar1 == 0) {
      return 0;
    }
  }
  return ~pMVar2[7].PhysicalAddress >> 0x1f;
}

