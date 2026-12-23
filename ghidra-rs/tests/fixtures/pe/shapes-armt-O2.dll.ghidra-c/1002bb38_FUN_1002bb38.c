
/* WARNING: Enum "SectionFlags": Some values do not have unique names */

IMAGE_SECTION_HEADER * FUN_1002bb38(int param_1)

{
  IMAGE_SECTION_HEADER *pIVar1;
  int iVar2;
  
  iVar2 = 7;
  pIVar1 = &IMAGE_SECTION_HEADER_10000170;
  do {
    if ((int)((uint)*(byte *)((int)&pIVar1->Characteristics + 3) << 0x1a) < 0) {
      if (param_1 == 0) {
        return pIVar1;
      }
      param_1 = param_1 + -1;
    }
    pIVar1 = pIVar1 + 1;
    iVar2 = iVar2 + -1;
  } while (iVar2 != 0);
  return (IMAGE_SECTION_HEADER *)0x0;
}

