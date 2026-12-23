
_IMAGE_SECTION_HEADER * __cdecl _FindPESectionByName(char *param_1)

{
  uint uVar1;
  int iVar2;
  IMAGE_SECTION_HEADER *pIVar3;
  int iVar4;
  
  uVar1 = strlen(param_1);
  if (uVar1 < 9) {
    iVar4 = 7;
    pIVar3 = &IMAGE_SECTION_HEADER_00400170;
    do {
      iVar2 = strncmp(pIVar3->Name,param_1,8);
      if (iVar2 == 0) {
        return (_IMAGE_SECTION_HEADER *)pIVar3;
      }
      pIVar3 = pIVar3 + 1;
      iVar4 = iVar4 + -1;
    } while (iVar4 != 0);
  }
  return (_IMAGE_SECTION_HEADER *)0x0;
}

